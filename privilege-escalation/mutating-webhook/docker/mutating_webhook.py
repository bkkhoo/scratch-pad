#!/usr/bin/env python3
"""
Kubernetes mutating admission webhook enforcing allowPrivilegeEscalation=false.

Detailed requirements:

Python code for a Kubernetes mutating webhook server:
- Mutate securityContext.allowPrivilegeEscalation to false.
- Only mutates on CREATE and UPDATE operations.
- Only mutates Deployment, StatefulSet, DaemonSet, Job, and CronJob.
- Mutates all containers and initContainers:
  - Skip ephemeralContainers, as they only exist on a Pod.
  - Skip mutation of the container if it has securityContext.privileged=true.
    - privileged=true is incompatible with allowPrivilegeEscalation=false.
  - Skip mutation of the container if the CAP_SYS_ADMIN capability is added.
    - CAP_SYS_ADMIN is incompatible with allowPrivilegeEscalation=false.
  - If the securityContext is not defined, set securityContext.allowPrivilegeEscalation to false.
  - If the securityContext.allowPrivilegeEscalation setting is already defined, set it to false.
- Skip Pods; OpenShift SCC will mutate Pods.
- Skip ReplicaSets; almost all ReplicaSets are owned by Deployments.
- Skip ReplicationControllers; almost all ReplicationControllers are owned by DeploymentConfigs.
- Skip Jobs if they are owned by CronJobs.
- If the Deployment or Pod template has the following annotation (match key and value), do nothing:
  - bypass-control/allow-privilege-escalation: "true"
- Allow the user to customize the following via environment variables:
  - webhook port: WEBHOOK_PORT; default "8443"
  - location of TLS cert file: TLS_CERT_FILE; default "/run/secrets/mutation-webhook/tls.crt"
  - location of TLS key file: TLS_KEY_FILE; default "/run/secrets/mutation-webhook/tls.key"
  - bypass annotation: BYPASS_ANNOTATION; default "bypass-control/allow-privilege-escalation"
  - log level: LOG_LEVEL, INFO or DEBUG; default INFO
- The server should have two endpoints:
  - /healthz - GET endpoint for liveness and readiness probes.
  - /mutate - POST endpoint for mutation.
- Support two levels of logging: DEBUG and INFO.
- Ensure log messages do not include improper output to guard against log injection.
- Use asyncio for the HTTP server.
- Use as few additional packages as possible.
- Suppress aiohttp.access logs for successful responses.
- Shut down the HTTP server gracefully upon receiving a SIGTERM or SIGINT signal.
- Ensure adherence to general and security best practices, and to PEP 8.
- Create a requirements.txt file listing the required packages and their versions.
"""

import asyncio
import base64
import json
import logging
import os
import re
import ssl
import sys
import time

from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any, NotRequired, Required, TypedDict

from aiohttp import web
from aiohttp.abc import AbstractAccessLogger

# Environment variable defaults
DEFAULT_WEBHOOK_PORT = "8443"
DEFAULT_TLS_CERT_FILE = "/run/secrets/mutation-webhook/tls.crt"
DEFAULT_TLS_KEY_FILE = "/run/secrets/mutation-webhook/tls.key"
DEFAULT_LOG_LEVEL = "INFO"
DEFAULT_BYPASS_ANNOTATION = "bypass-control/allow-privilege-escalation"

# Log injection sanitization patterns; control characters stripped from logs:
#   \x00-\x1f:          ASCII control characters
#   \x00-\x09\x0b-\x1f: ASCII control characters, except linefeed
#   \x7f-\x9f:          ASCII DEL and C1 control codes
#   \u2028\u2029:       Unicode line/paragraph separators
CONTROL_CHARS_REGEX = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
TRACEBACK_CONTROL_CHARS_REGEX = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u2028\u2029]")

# TLS configuration
MIN_TLS_VERSION = ssl.TLSVersion.TLSv1_3
# TLS ciphers are ignored for TLSv1_3, retained here in case MIN_TLS_VERSION is lowered to TLSv1_2:
#   ECDHE+AESGCM    - ECDHE key exchange with AES-GCM encryption
#   ECDHE+CHACHA20  - ECDHE key exchange with ChaCha20-Poly1305 encryption
#   !aNULL          - excludes anonymous cipher suites (no authentication)
#   !eNULL          - excludes NULL encryption suites
#   !SHA            - excludes suites using the SHA-1 hash function
TLS_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL:!SHA"
CERT_RELOAD_INTERVAL_SEC = 180
CERT_RELOAD_MAX_ATTEMPTS = 3
CERT_RELOAD_RETRY_DELAY_SEC = 0.5

# Admission request constraints
#  Default etcd max object size: 1.5 MiB
#  UPDATE sends both request.object and request.oldObject (~3.0 MiB)
#  ~1 MiB headroom for AdmissionReview metadata and serialization overhead
MAX_REQUEST_SIZE = 4 * 1024 * 1024
VALID_CONTENT_TYPE = "application/json"
ADMISSION_API_VERSION = "admission.k8s.io/v1"
SUPPORTED_OPERATIONS = frozenset({"CREATE", "UPDATE"})
# Map (group, kind) -> path to PodTemplateSpec
WORKLOAD_TEMPLATE_PATHS: dict[tuple[str, str], tuple[str, ...]] = {
    ("apps", "Deployment"): ("spec", "template"),
    ("apps", "StatefulSet"): ("spec", "template"),
    ("apps", "DaemonSet"): ("spec", "template"),
    ("batch", "Job"): ("spec", "template"),
    ("batch", "CronJob"): ("spec", "jobTemplate", "spec", "template")
}
SUPPORTED_RESOURCES = frozenset(WORKLOAD_TEMPLATE_PATHS.keys())

# ephemeralContainers only exist on Pods, which are skipped in favor of OpenShift SCC
CONTAINER_TYPES = ("initContainers", "containers")
INCOMPATIBLE_CAPS = frozenset({"ALL", "SYS_ADMIN", "CAP_SYS_ADMIN"})

logger = logging.getLogger("mutating-webhook")


class AdmissionResponse(TypedDict):
    """Schema for AdmissionReview.response."""
    uid: Required[str]
    allowed: Required[bool]
    patch: NotRequired[str]
    patchType: NotRequired[str]


class AdmissionReviewResponse(TypedDict):
    """Schema for top-level AdmissionReview response."""
    apiVersion: Required[str]
    kind: Required[str]
    response: Required[AdmissionResponse]


def sanitize_log_str(value: Any) -> str:
    """Escape control characters to prevent log injection."""
    return CONTROL_CHARS_REGEX.sub(lambda m: f"\\x{ord(m.group(0)):02x}", str(value))


@dataclass(frozen=True)
class WebhookConfig:
    """Validated runtime configuration loaded from environment variables."""
    port: int
    tls_cert_file: str
    tls_key_file: str
    log_level: str
    bypass_annotation: str

    @classmethod
    def from_env(cls) -> "WebhookConfig":
        """Load and validate configuration from environment variables."""
        raw_port = os.getenv("WEBHOOK_PORT", DEFAULT_WEBHOOK_PORT).strip()
        try:
            port = int(raw_port)
            if not 1024 <= port <= 65535:
                raise ValueError("Port out of range")
        except ValueError as exc:
            raise ValueError(
                f"Invalid WEBHOOK_PORT '{sanitize_log_str(raw_port)}': must be an integer 1024-65535"
            ) from exc

        log_level = os.getenv("LOG_LEVEL", DEFAULT_LOG_LEVEL).strip().upper()
        if log_level not in {"DEBUG", "INFO"}:
            raise ValueError(
                f"Invalid LOG_LEVEL '{sanitize_log_str(log_level)}': must be DEBUG or INFO"
            )

        bypass_annotation = os.getenv("BYPASS_ANNOTATION", DEFAULT_BYPASS_ANNOTATION).strip()
        if not bypass_annotation:
            raise ValueError("Invalid BYPASS_ANNOTATION: must not be empty")

        tls_cert_file = os.getenv("TLS_CERT_FILE", DEFAULT_TLS_CERT_FILE).strip()
        tls_key_file = os.getenv("TLS_KEY_FILE", DEFAULT_TLS_KEY_FILE).strip()
        if not tls_cert_file or not tls_key_file:
            raise ValueError("TLS_CERT_FILE and TLS_KEY_FILE must not be empty")

        return cls(
            port=port,
            tls_cert_file=tls_cert_file,
            tls_key_file=tls_key_file,
            log_level=log_level,
            bypass_annotation=bypass_annotation
        )


class TLSReloader:
    # pylint: disable=too-few-public-methods
    """Manage SSLContext and reload rotated Kubernetes TLS secrets in-place."""
    def __init__(self, cert_file: str, key_file: str) -> None:
        """Initialize instance."""
        self.cert_file = cert_file
        self.key_file = key_file
        self.healthy = False
        self._validate_files()
        self.ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        self.ctx.minimum_version = MIN_TLS_VERSION
        # tls cipher not required for TLSv1_3, keeping here in case reverting back to TLSv1_2
        if MIN_TLS_VERSION == ssl.TLSVersion.TLSv1_2:
            self.ctx.set_ciphers(TLS_CIPHERS)
        self._last_stat = self._reload_with_retry()
        self.healthy = True

    def _validate_files(self) -> None:
        """Validate cert and key files exist."""
        missing = [p for p in (self.cert_file, self.key_file) if not os.path.isfile(p)]
        if missing:
            raise FileNotFoundError(
                f"Required TLS file(s) not found: {', '.join(sanitize_log_str(p) for p in missing)}"
            )

    def _get_file_identities(self) -> tuple[tuple[int, int], tuple[int, int]]:
        """Get (inode, mtime_ns) for cert and key to detect rotations."""
        cert_st = os.stat(self.cert_file)
        key_st = os.stat(self.key_file)
        return ((cert_st.st_ino, cert_st.st_mtime_ns), (key_st.st_ino, key_st.st_mtime_ns))

    def _reload_with_retry(self) -> tuple[tuple[int, int], tuple[int, int]]:
        """Reload cert chain with short retries."""
        for attempt in range(CERT_RELOAD_MAX_ATTEMPTS):
            try:
                self.ctx.load_cert_chain(certfile=self.cert_file, keyfile=self.key_file)
                return self._get_file_identities()
            except (OSError, ssl.SSLError):
                if attempt == CERT_RELOAD_MAX_ATTEMPTS - 1:
                    raise
                time.sleep(CERT_RELOAD_RETRY_DELAY_SEC)
        return self._last_stat  # unreachable, satisfies type checker

    async def watcher(self) -> None:
        """Background task to poll for certificate rotation without blocking handshakes."""
        while True:
            await asyncio.sleep(CERT_RELOAD_INTERVAL_SEC)
            try:
                current_stat = await asyncio.to_thread(self._get_file_identities)
                if current_stat != self._last_stat:
                    self._last_stat = await asyncio.to_thread(self._reload_with_retry)
                    self.healthy = True
                    logger.info("Reloaded rotated TLS certificate and key")
            except (OSError, ssl.SSLError) as exc:
                self.healthy = False
                logger.warning("Failed to reload TLS certificate: %s", exc)


CONFIG_KEY: web.AppKey[WebhookConfig] = web.AppKey("config", WebhookConfig)
TLS_RELOADER_KEY: web.AppKey[TLSReloader] = web.AppKey("tls_reloader", TLSReloader)


class SanitizingFormatter(logging.Formatter):
    """Escape control characters in log messages while preserving indented tracebacks."""
    def format(self, record: logging.LogRecord) -> str:
        """Format log record with sanitized header and indented traceback."""
        saved_exc_info = record.exc_info
        saved_exc_text = record.exc_text
        record.exc_info = None
        record.exc_text = None
        header = sanitize_log_str(super().format(record))
        record.exc_info = saved_exc_info
        record.exc_text = saved_exc_text
        if record.exc_info and not record.exc_text:
            record.exc_text = self.formatException(record.exc_info)
        if record.exc_text:
            # strip dangerous control characters except \n
            safe_tb = TRACEBACK_CONTROL_CHARS_REGEX.sub("", record.exc_text)
            indented_tb = "\n".join(f"  | {line}" for line in safe_tb.splitlines())
            return f"{header}\n{indented_tb}"
        return header


# Example with list: deep_get(object, "spec", "template", "spec", "containers", 0, "name")
def deep_get(mapping: Any, *keys: Any) -> Any:
    """Safely traverse nested dicts/lists, returning None if any lookup fails."""
    current = mapping
    for key in keys:
        if isinstance(current, dict):
            current = current.get(key)
        elif isinstance(current, (list, tuple)):
            try:
                current = current[int(key)]
            except (ValueError, IndexError):
                return None
        else:
            return None
    return current


def validate_admission_review(payload: Any) -> tuple[str, str, dict[str, Any], list[str]]:
    """Validate AdmissionReview payload and extract (uid, apiVersion, request, errors)."""
    if not isinstance(payload, dict):
        return "", "", {}, ["Expected JSON object"]
    errors: list[str] = []

    api_version = payload.get("apiVersion")
    kind = payload.get("kind")
    if api_version != ADMISSION_API_VERSION or kind != "AdmissionReview":
        errors.append(f"Unsupported apiVersion/kind: {api_version!r}/{kind!r}")

    req = payload.get("request")
    if not isinstance(req, dict):
        errors.append("Missing or invalid 'request' object")
        return "", str(api_version or ""), {}, errors

    uid = req.get("uid")
    if not isinstance(uid, str) or not uid.strip():
        errors.append("Missing or empty 'request.uid'")
        uid = ""      # satisfies type checker

    req_kind = req.get("kind")
    req_obj = req.get("object")
    checks = (
        (isinstance(req_kind, dict), "request.kind"),
        (isinstance(req_kind, dict) and isinstance(req_kind.get("group"), str), "request.kind.group"),
        (isinstance(req_kind, dict) and isinstance(req_kind.get("kind"), str), "request.kind.kind"),
        (isinstance(req.get("operation"), str), "request.operation"),
        (isinstance(req_obj, dict), "request.object"),
        (isinstance(req_obj, dict) and isinstance(req_obj.get("metadata"), dict), "request.object.metadata")
    )
    errors.extend(f"Missing or invalid {msg!r}" for valid, msg in checks if not valid)

    return uid, str(api_version or ADMISSION_API_VERSION), req, errors


def as_dict(value: Any) -> dict[str, Any]:
    """Return the input unchanged if it is a dict, otherwise returns an empty dict."""
    return value if isinstance(value, dict) else {}


def as_list(value: Any) -> list[Any]:
    """Return the input unchanged if it is a list, otherwise returns an empty list."""
    return value if isinstance(value, list) else []


def get_pod_template_and_path(
    obj: dict[str, Any], group: str, kind: str
) -> tuple[dict[str, Any] | None, str]:
    """Retrieve the PodTemplateSpec and its JSON base path."""
    path_keys = WORKLOAD_TEMPLATE_PATHS.get((group, kind))
    if not path_keys:
        return None, ""
    template = deep_get(obj, *path_keys)
    base_path = "/" + "/".join(path_keys)
    return (template if isinstance(template, dict) else None), base_path


def has_bypass_annotation(obj: dict[str, Any], pod_template: dict[str, Any], annotation_key: str) -> bool:
    """Check if bypass annotation is set to 'true' on workload or PodTemplateSpec."""
    return (
        deep_get(obj, "metadata", "annotations", annotation_key) == "true"
        or deep_get(pod_template, "metadata", "annotations", annotation_key) == "true"
    )


def has_incompatible_capability(security_context: dict[str, Any]) -> bool:
    """Check if container adds capabilities incompatible with allowPrivilegeEscalation=false."""
    added_caps = as_list(deep_get(security_context, "capabilities", "add"))
    return any(
        cap.upper() in INCOMPATIBLE_CAPS for cap in added_caps if isinstance(cap, str)
    )


def build_container_patch(
    idx: int, container_type: str, base_path: str, container: dict[str, Any]
) -> dict[str, Any] | None:
    """Build a single JSON Patch operation for a container if mutation is applicable."""
    container_name = container.get("name", f"index-{idx}")
    container_path = f"{base_path}/spec/{container_type}/{idx}"
    security_context = container.get("securityContext")

    if not isinstance(security_context, dict):
        op = "replace" if "securityContext" in container else "add"
        path = f"{container_path}/securityContext"
        value = {"allowPrivilegeEscalation": False}
    elif security_context.get("privileged") is True:
        logger.debug(
            "Skipping %s/%s: privileged=true is incompatible with allowPrivilegeEscalation=false",
            container_type,
            container_name
        )
        return None
    elif has_incompatible_capability(security_context):
        logger.warning(
            "Skipping %s/%s: incompatible capability is set with allowPrivilegeEscalation=false",
            container_type,
            container_name
        )
        return None
    elif security_context.get("allowPrivilegeEscalation") is False:
        return None
    else:
        op = "replace" if "allowPrivilegeEscalation" in security_context else "add"
        path = f"{container_path}/securityContext/allowPrivilegeEscalation"
        value = False

    logger.debug(
        "Setting securityContext.allowPrivilegeEscalation=false on %s/%s",
        container_type,
        container_name
    )
    return {"op": op, "path": path, "value": value}


def build_json_patch(
    obj: dict[str, Any], group: str, kind: str, fq_name: str, bypass_annotation: str
) -> list[dict[str, Any]]:
    """Build JSON patch operations to enforce allowPrivilegeEscalation=false."""
    pod_template, base_path = get_pod_template_and_path(obj, group, kind)
    if not pod_template:
        logger.debug("No pod template found for %s/%s", group, kind)
        return []
    if has_bypass_annotation(obj, pod_template, bypass_annotation):
        logger.info(
            "Skipping mutation for %s %s due to bypass annotation '%s: \"true\"'",
            kind,
            fq_name,
            bypass_annotation
        )
        return []

    patches: list[dict[str, Any]] = []
    pod_spec = as_dict(pod_template.get("spec"))
    for container_type in CONTAINER_TYPES:
        for idx, container in enumerate(as_list(pod_spec.get(container_type))):
            if not isinstance(container, dict):
                continue
            patch = build_container_patch(idx, container_type, base_path, container)
            if patch is not None:
                patches.append(patch)
    return patches


def is_cronjob_owned_job(group: str, kind: str, metadata: dict[str, Any]) -> bool:
    """Check if the Job is owned by a CronJob."""
    if (group, kind) != ("batch", "Job"):
        return False
    for ref in as_list(metadata.get("ownerReferences")):
        ref_dict = as_dict(ref)
        if (
            ref_dict.get("kind") == "CronJob"
            and ref_dict.get("controller") is True
            and str(ref_dict.get("apiVersion", "")).startswith("batch/")
        ):
            return True
    return False


def admission_review(
    uid: str, api_version: str, req_body: dict[str, Any], bypass_annotation: str
) -> tuple[AdmissionReviewResponse, str]:
    """Process an AdmissionReview."""
    json_patch = ""
    operation = req_body.get("operation", "<unknown-ops>")
    group = str(deep_get(req_body, "kind", "group") or "")
    kind = str(deep_get(req_body, "kind", "kind") or "")
    obj = as_dict(req_body.get("object"))
    metadata = as_dict(obj.get("metadata"))
    name = metadata.get("name") or metadata.get("generateName", "<unknown>")
    namespace = req_body.get("namespace") or metadata.get("namespace") or "default"
    fq_name = f"{namespace}/{name}"
    logger.debug("AdmissionReview request: uid=%s %s %s %s", uid, operation, kind, fq_name)
    admission_response: AdmissionResponse = {"uid": uid, "allowed": True}

    # the MutatingWebhookConfiguration rules should precisely define the resources and operations
    if (
        operation in SUPPORTED_OPERATIONS
        and (group, kind) in SUPPORTED_RESOURCES
        and not req_body.get("subResource")
    ):
        logger.debug("Reviewing %s %s", kind, fq_name)
        if is_cronjob_owned_job(group, kind, metadata):
            logger.info("Skipping mutation for %s %s owned by CronJob", kind, fq_name)
        else:
            patches = build_json_patch(obj, group, kind, fq_name, bypass_annotation)
            if patches:
                json_patch = json.dumps(patches, separators=(",", ":"))
                admission_response["patchType"] = "JSONPatch"
                admission_response["patch"] = base64.b64encode(
                    json_patch.encode("utf-8")
                ).decode("utf-8")
                logger.info("Applied %d JSONPatch operation(s) to %s %s", len(patches), kind, fq_name)
            else:
                logger.debug("No mutations required for %s %s", kind, fq_name)
    return {
        "apiVersion": api_version,
        "kind": "AdmissionReview",
        "response": admission_response
    }, json_patch


async def handle_mutate(request: web.Request) -> web.Response:
    """Handle Kubernetes AdmissionReview POST requests."""
    if request.content_type != VALID_CONTENT_TYPE:
        logger.warning("Rejected request with unsupported Content-Type: %s", request.content_type)
        return web.Response(status=415, text=f"Content-Type must be {VALID_CONTENT_TYPE}")
    try:
        review_req = await request.json()
    except web.HTTPRequestEntityTooLarge:
        logger.warning("Rejected AdmissionReview exceeding max size (%d bytes)", MAX_REQUEST_SIZE)
        return web.Response(status=413, text=f"Maximum request body size {MAX_REQUEST_SIZE} exceeded")
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        logger.error("Failed to parse AdmissionReview JSON: %s", exc)
        return web.Response(status=400, text="Invalid JSON payload")

    uid, api_version, req_body, errors = validate_admission_review(review_req)
    if errors:
        logger.error("Invalid AdmissionReview payload: %s", ", ".join(errors))
        return web.Response(status=422, text="Invalid AdmissionReview JSON payload")

    try:
        review_resp, json_patch = admission_review(
            uid, api_version, req_body, request.app[CONFIG_KEY].bypass_annotation
        )
    # broad exceptions for unforeseen edge cases in AdmissionReview payload processing
    except Exception:       # pylint: disable=broad-exception-caught
        logger.exception("Unexpected error processing AdmissionReview uid=%s", uid)
        return web.Response(status=500, text="Internal webhook processing error")

    logger.debug("AdmissionReview response: uid=%s patch=%s", uid, json_patch or '""')
    return web.json_response(review_resp)


async def handle_healthz(request: web.Request) -> web.Response:
    """Handle Kubernetes liveness/readiness probe GET requests."""
    if not request.app[TLS_RELOADER_KEY].healthy:
        return web.Response(status=503, text="TLS certificate unhealthy")
    return web.Response(status=200, text="ok")


class CustomAccessLogger(AbstractAccessLogger):
    """Custom access logger; suppresses successful (< 400) responses."""
    def log(self, request: web.BaseRequest, response: web.StreamResponse, _time: float) -> None:
        """Only logs 4xx and 5xx responses."""
        # the _time parameter is required, but is not used here
        if response.status < 400:
            return
        self.logger.warning("%s %s %s %d", request.remote, request.method, request.path, response.status)


def configure_logging(level_name: str) -> None:
    """Configure root logging with global control-character sanitization."""
    handler = logging.StreamHandler()
    handler.setFormatter(
        SanitizingFormatter(
            fmt="%(asctime)s.%(msecs)03d %(levelname)s %(name)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"
        )
    )
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(getattr(logging, level_name))
    logging.getLogger("asyncio").setLevel(logging.WARNING)  # not interested in INFO/DEBUG logs from asyncio


async def manage_tls_watcher(app: web.Application) -> AsyncIterator[None]:
    """Start and cleanly stop the TLS certificate watcher with the app lifecycle."""
    watcher_task = asyncio.create_task(app[TLS_RELOADER_KEY].watcher())
    yield
    watcher_task.cancel()
    try:
        await watcher_task
    except asyncio.CancelledError:
        pass


def create_app(config: WebhookConfig, tls_reloader: TLSReloader) -> web.Application:
    """Build and configure the aiohttp application."""
    app = web.Application(client_max_size=MAX_REQUEST_SIZE)
    app[CONFIG_KEY] = config
    app[TLS_RELOADER_KEY] = tls_reloader
    app.router.add_post("/mutate", handle_mutate)
    app.router.add_get("/healthz", handle_healthz)
    app.cleanup_ctx.append(manage_tls_watcher)
    return app


def run_server() -> int:
    """Configure and start the webhook server."""
    try:
        config = WebhookConfig.from_env()
        configure_logging(config.log_level)
        tls_reloader = TLSReloader(config.tls_cert_file, config.tls_key_file)
    except (ValueError, OSError, ssl.SSLError) as exc:
        print(f"Startup configuration error: {sanitize_log_str(exc)}", file=sys.stderr)
        return 1

    app = create_app(config, tls_reloader)
    logger.info(
        "Mutating webhook server listening on 0.0.0.0:%d, bypass_annotation=%s",
        config.port,
        config.bypass_annotation
    )
    web.run_app(
        app,
        host="0.0.0.0",
        port=config.port,
        ssl_context=tls_reloader.ctx,
        access_log_class=CustomAccessLogger,
        shutdown_timeout=10.0,   # parameter is a float type
        handle_signals=True,
        print=None               # suppress aiohttp default startup message
    )
    return 0


if __name__ == "__main__":
    sys.exit(run_server())
