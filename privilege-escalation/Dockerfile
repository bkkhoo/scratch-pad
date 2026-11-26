# stage 1: build
FROM registry.access.redhat.com/ubi10/ubi-minimal:10.3 as builder

ENV HOME /opt/privilege-escalation
WORKDIR $HOME

USER root

COPY setuid-demo.go ./

RUN microdnf --assumeyes --setopt=tsflags=nodocs --setopt=install_weak_deps=0 install golang \
 && microdnf -y clean all \
 && go build -o $HOME/setuid-demo setuid-demo.go

# stage 2: final image
FROM registry.access.redhat.com/ubi10/ubi-minimal:10.3

LABEL product.description="test privilege escalation" \
      product.display-name=TestPrivilegeEscalation \
      product.version=1.1

ENV HOME /opt/privilege-escalation
WORKDIR $HOME

USER root

COPY --from=builder $HOME/setuid-demo $HOME/setuid-demo

RUN microdnf --assumeyes --setopt=tsflags=nodocs --setopt=install_weak_deps=0 update \
 && microdnf --assumeyes --setopt=tsflags=nodocs --setopt=install_weak_deps=0 install procps-ng \
 && microdnf --assumeyes clean all \
 && ln -sf /usr/bin/python3.12 /usr/bin/python3 \
 && chown -R 8888:0 $HOME \
 && chmod -R g+rw $HOME \
 && chown root:0 $HOME/setuid-demo \
 && chmod u+s $HOME/setuid-demo

USER 8888
