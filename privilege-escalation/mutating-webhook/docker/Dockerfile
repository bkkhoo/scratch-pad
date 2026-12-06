FROM registry.access.redhat.com/ubi10/ubi-minimal:10.3

LABEL product.description="Kubernetes mutating admission webhook to set allowPrivilegeEscalation=false" \
      product.display-name="Mutating Webhook: allowPrivilegeEscalation=false" \
      product.version="1.1" \
      io.k8s.description="Kubernetes mutating admission webhook to set allowPrivilegeEscalation=false" \
      io.k8s.display-name="Mutating Webhook: allowPrivilegeEscalation=false" \
      io.openshift.expose-services="8443:https" \
      io.openshift.tags="openshift,kubernetes,webhook,security"

ENV HOME=/opt/allow-privilege-escalation \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

USER root
WORKDIR $HOME
COPY --chown=8001:0  \
     requirements.txt \
     mutating_webhook.py \
     ./

RUN microdnf --assumeyes --setopt=tsflags=nodocs --setopt=install_weak_deps=0 install python3.12 python3.12-pip && \
    ln --symbolic --force /usr/bin/python3.12 /usr/bin/python3 && \
    python3 -m pip install --no-cache-dir --only-binary :all: --requirement requirements.txt && \
    python3 -m compileall -b -q mutating_webhook.py && \
    rm --force mutating_webhook.py requirements.txt &&\
    microdnf remove --assumeyes python3.12-pip &&\
    microdnf clean all && \
    rm --recursive --force /var/cache/dnf /root/.cache && \
    chown --recursive 8001:0 $HOME && \
    chmod --recursive g=u $HOME

USER 8001
EXPOSE 8443/tcp
ENTRYPOINT ["python3", "mutating_webhook.pyc"]
