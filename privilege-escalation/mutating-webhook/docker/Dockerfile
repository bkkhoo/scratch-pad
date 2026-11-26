FROM registry.access.redhat.com/ubi10/ubi-minimal:10.3

LABEL product.description="Set allowPrivilegeEscalation=false" \
      product.display-name=allowPrivilegeEscalation-false \
      product.version=1.1

ENV HOME /opt/allow-privilege-escalation
WORKDIR $HOME

USER root
COPY --chown=8001:0  \
     requirements.txt \
     mutating-webhook.py \
     ./

RUN microdnf --assumeyes --setopt=tsflags=nodocs --setopt=install_weak_deps=0 update \
 && microdnf --assumeyes --setopt=tsflags=nodocs --setopt=install_weak_deps=0 install python3.12 python3.12-pip \
 && microdnf --assumeyes clean all \
 && ln -sf /usr/bin/python3.12 /usr/bin/python3 \
 && python3.12 -m pip install --no-cache-dir --only-binary :all: --requirement requirements.txt \
 && python3.12 -m compileall *.py \
 && rm -f *.py \
 && chown -R 8001:0 $HOME \
 && chmod -R g+rw $HOME

USER 8001
EXPOSE 8443/tcp
ENTRYPOINT ["python3.12", "__pycache__/mutating-webhook.cpython-312.pyc"]
