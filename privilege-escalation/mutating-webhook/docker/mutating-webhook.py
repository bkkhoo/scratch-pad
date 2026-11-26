#!/usr/bin/env python3
'''
python code for a kubernetes mutating webhook server to set the allowPrivilegeEscalation setting:
- use asyncio for the http server
- use as few additional packages as possible
- create a requirements.txt file listing the required packages and their versions
- the server should have two endpoints:
  - /healthz - GET endpoint for liveness and readiness probes
  - /mutate - POST endpoint for mutation
- check Deployment, StatefulSet, DaemonSet, Job, and CronJob, instead of Pod
- check both containers and initContainers
- if the deployment or pod template has the following annotation (match key and value), do nothing:
  - bypass-check/allow-privilege-escalation: "true"
- if the allowPrivilegeEscalation setting is not defined, set it to false
- if the allowPrivilegeEscalation setting is already defined, set it to false
- support two levels of logging: DEBUG and INFO
- allow the user to customize the following via environment variables:
  - webhook port: WEBHOOK_PORT; default "8443"
  - location of tls cert file: TLS_CERT_FILE;  default "/run/secrets/mutation-webhook/tls.crt"
  - location of tls key file: TLS_KEY_FILE; default "/run/secrets/mutation-webhook/tls.key"
  - bypass annotation: BYPASS_ANNOTATION; default "bypass-privilege-escalation-check"
  - log level: LOG_LEVEL, INFO or DEBUG; default INFO
- suppress aiohttp.access logs for successful responses
- shut down the HTTP server gracefully upon receiving a SIGTERM or SIGINT signal
'''

import asyncio
import base64
import json
import logging
import os
import signal
import ssl
import sys

from typing import Any, Dict, List, Optional, Tuple
from aiohttp import web
from aiohttp.abc import AbstractAccessLogger

# configuration via environment variables with default
WEBHOOK_PORT = int(os.getenv("WEBHOOK_PORT", "8443"))
TLS_CERT_FILE = os.getenv("TLS_CERT_FILE", "/run/secrets/mutation-webhook/tls.crt")
TLS_KEY_FILE = os.getenv("TLS_KEY_FILE", "/run/secrets/mutation-webhook/tls.key")
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
BYPASS_ANNOTATION = os.getenv("BYPASS_ANNOTATION", "bypass-control/allow-privilege-escalation")

# mutating webhook will modify the following resource kinds
SUPPORTED_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}

# logging setup
logging.basicConfig(
    level=logging.DEBUG if LOG_LEVEL == "DEBUG" else logging.INFO,
    datefmt="%Y-%m-%d %H:%M:%S",
    format="%(asctime)s.%(msecs)03d %(levelname)s %(name)s: %(message)s"
)
logger = logging.getLogger("mutating-webhook")


def get_pod_template_and_path(obj: Dict[str, Any], kind: str) -> Tuple[Optional[Dict[str, Any]], str]:
    """
    returns the pod template dictionary and its JSON base path
    """
    if kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}:
        template = obj.get("spec", {}).get("template")
        return template, "/spec/template"
    if kind == "CronJob":
        template = obj.get("spec", {}).get("jobTemplate", {}).get("spec", {}).get("template")
        return template, "/spec/jobTemplate/spec/template"
    return None, ""


def generate_json_patch(obj: Dict[str, Any], kind: str) -> List[Dict[str, Any]]:
    """
    inspects the workload's pod template and builds JSON patch operations
    to force allowPrivilegeEscalation=false on all containers and initContainers
    """
    pod_template, base_path = get_pod_template_and_path(obj, kind)
    if not pod_template:
        logger.debug("No pod template found for kind=%s", kind)
        return []
    # check bypass annotation on workload metadata or pod-template metadata
    workload_annotations = obj.get("metadata", {}).get("annotations") or {}
    pod_annotations = pod_template.get("metadata", {}).get("annotations") or {}
    if (str(workload_annotations.get(BYPASS_ANNOTATION, "")).lower() == "true" or
        str(pod_annotations.get(BYPASS_ANNOTATION, "")).lower() == "true"
    ):
        logger.info("Skipping mutation due to bypass annotation '%s: \"true\"'", BYPASS_ANNOTATION)
        return []
    patches: List[Dict[str, Any]] = []
    pod_spec = pod_template.get("spec", {})
    for container_type in ("containers", "initContainers"):
        containers = pod_spec.get(container_type)
        if not containers:
            continue
        for idx, container in enumerate(containers):
            container_name = container.get("name", f"index-{idx}")
            container_path = f"{base_path}/spec/{container_type}/{idx}"
            security_context = container.get("securityContext", None)
            if security_context is None:
                logger.debug(
                    "No securityContext, adding securityContext.allowPrivilegeEscalation=false to %s/%s",
                    container_type,
                    container_name
                )
                patches.append(
                    {
                        "op": "add",
                        "path": f"{container_path}/securityContext",
                        "value": {"allowPrivilegeEscalation": False}
                    }
                )
            elif "allowPrivilegeEscalation" not in security_context:
                logger.debug(
                    "Adding securityContext.allowPrivilegeEscalation=false to %s/%s",
                    container_type,
                    container_name
                )
                patches.append(
                    {
                        "op": "add",
                        "path": f"{container_path}/securityContext/allowPrivilegeEscalation",
                        "value": False
                    }
                )
            # override as long as allowPrivilegeEscalation != false
            elif security_context.get("allowPrivilegeEscalation") is not False:
                logger.debug(
                    "Overriding securityContext.allowPrivilegeEscalation from %s to false on %s/%s",
                    security_context.get("allowPrivilegeEscalation", "<unknown>"),
                    container_type,
                    container_name
                )
                patches.append(
                    {
                        "op": "replace",
                        "path": f"{container_path}/securityContext/allowPrivilegeEscalation",
                        "value": False
                    }
                )
            else:
                logger.debug(
                    "securityContext.allowPrivilegeEscalation already set to false on %s/%s",
                    container_type,
                    container_name
                )
    return patches


async def handle_mutate(request: web.Request) -> web.Response:
    """
    handles Kubernetes AdmissionReview mutating requests
    """
    try:
        review_req = await request.json()
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        logger.error("Failed to parse AdmissionReview JSON: %s", exc)
        return web.Response(status=400, text="Invalid JSON payload")
    logger.debug("Received AdmissionReview: %s", json.dumps(review_req))
    req_body = review_req.get("request", {})
    uid = req_body.get("uid", "")
    kind = req_body.get("kind", {}).get("kind", "")
    admission_response: Dict[str, Any] = {
        "uid": uid,
        "allowed": True    # always allow the AdmissionReview, no patchType and patch properties when nothing to mutate
    }
    if kind in SUPPORTED_KINDS:
        namespace = req_body.get("namespace", "default")
        obj = req_body.get("object", {})
        name = obj.get("metadata", {}).get("name") or obj.get("metadata", {}).get("generateName", "<unknown>")
        logger.info("Reviewing %s %s/%s", kind, namespace, name)
        patches = generate_json_patch(obj, kind)
        if patches:
            patch_bytes = json.dumps(patches).encode("utf-8")
            admission_response["patchType"] = "JSONPatch"
            admission_response["patch"] = base64.b64encode(patch_bytes).decode("utf-8")
            logger.info(
                "Applied %d JSONPatch operation(s) to %s %s/%s",
                len(patches),
                kind,
                namespace,
                name
            )
        else:
            logger.info("No mutations required for %s %s/%s", kind, namespace, name)
    else:
        logger.debug("Ignoring unsupported kind: %s", kind)
    review_resp = {
        "apiVersion": review_req.get("apiVersion", "admission.k8s.io/v1"),
        "kind": review_req.get("kind", "AdmissionReview"),
        "response": admission_response
    }
    logger.debug("AdmissionReview response: %s", json.dumps(review_resp))
    return web.json_response(review_resp)


async def handle_healthz(_request: web.Request) -> web.Response:
    """
    handles Kubernetes liveness/readiness probe requests
    """
    return web.Response(status=200, text="ok")


def validate_tls_files(cert_file: str, key_file: str) -> None:
    """
    verify that the TLS certificate and key files exist and are regular files
    """
    missing = [path for path in (cert_file, key_file) if not os.path.isfile(path)]
    if missing:
        for path in missing:
            logger.error("Required TLS file not found: %s", path)
        sys.exit(1)


class CustomAccessLogger(AbstractAccessLogger):
    """
    custom access logger
    """
    def log(self, request: web.BaseRequest, response: web.StreamResponse, time: float) -> None:
        """
        only logs 4xx and 5xx responses
        """
        if response.status < 400:
            return
        self.logger.info(f'{request.remote} {request.method} {request.path} {response.status}')


async def run_server() -> None:
    """
    setup and run webhook server
    """
    app = web.Application()
    app.router.add_post("/mutate", handle_mutate)
    app.router.add_get("/healthz", handle_healthz)
    validate_tls_files(TLS_CERT_FILE, TLS_KEY_FILE)
    ssl_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ssl_context.load_cert_chain(certfile=TLS_CERT_FILE, keyfile=TLS_KEY_FILE)
    runner = web.AppRunner(app, access_log_class=CustomAccessLogger)    # use custom logger
    await runner.setup()
    site = web.TCPSite(runner, host="0.0.0.0", port=WEBHOOK_PORT, ssl_context=ssl_context)
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    def _signal_handler(sig_name: str) -> None:
        logger.info("Received %s, initiating graceful shutdown...", sig_name)
        stop_event.set()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, _signal_handler, sig.name)
    await site.start()
    logger.info(
        "Mutating webhook server listening on 0.0.0.0:%d, bypass_annotation=%s",
        WEBHOOK_PORT,
        BYPASS_ANNOTATION
    )
    await stop_event.wait()
    await runner.cleanup()
    logger.info("Server shutdown complete.")


if __name__ == "__main__":
    asyncio.run(run_server())
