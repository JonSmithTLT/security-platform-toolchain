# The machines of the lived-in test: a developer's workplace, and the server with the company's packages.
ARG ROCKY=docker.io/library/rockylinux:8.10@sha256:bb506c7fb739275cb4af329f8ff21c558af43b4398bf1bb3d93ae417dac92732

FROM ${ROCKY} AS harbour
RUN dnf -y -q install gcc rpm-build createrepo_c openssl && dnf clean all
COPY harbour /harbour
WORKDIR /harbour
RUN mkdir -p /out/opt/harbour/lib /out/opt/harbour/include /repo \
    && gcc -g -O2 -c brine.c && ar rcs /out/opt/harbour/lib/libbrine.a brine.o \
    && gcc -g -O2 -shared -fPIC -Wl,-soname,libkelp.so.1 kelp.c -o /out/opt/harbour/lib/libkelp.so.1 \
    && ln -s libkelp.so.1 /out/opt/harbour/lib/libkelp.so \
    && cp brine.h kelp.h /out/opt/harbour/include/ \
    && rpmbuild -bb --define '_rpmdir /repo' ledger.spec && createrepo_c /repo
# The company signs with its own authority, which only machines that were told about it trust.
RUN mkdir /ca && cd /ca \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=Harbour internal authority" -keyout ca.key -out ca.crt \
    && openssl req -newkey rsa:2048 -nodes -subj "/CN=packages.harbour.example" -keyout server.key -out server.csr \
    && printf 'subjectAltName=DNS:packages.harbour.example\n' > names \
    && openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 -extfile names -out server.crt

# The image that everybody at the invented company builds in.
FROM ${ROCKY} AS build
RUN dnf -y -q install gcc gcc-c++ make cmake && dnf clean all
COPY --from=harbour /out/opt/harbour /opt/harbour
COPY --from=harbour /repo/noarch /tmp/rpm
RUN rpm -i /tmp/rpm/*.rpm && rm -r /tmp/rpm && echo /opt/harbour/lib > /etc/ld.so.conf.d/harbour.conf && ldconfig

FROM ${ROCKY} AS office
RUN dnf -y -q install dnsmasq python3.12 && dnf clean all
COPY --from=harbour /repo /srv/rocky8
COPY --from=harbour /ca /ca
COPY office.py /
CMD ["python3.12", "/office.py"]

FROM ${ROCKY} AS workplace
RUN dnf -y -q install epel-release dnf-plugins-core \
    && dnf -y -q module enable nodejs:22 \
    && dnf config-manager --add-repo https://download.docker.com/linux/rhel/docker-ce.repo \
    && dnf -y -q install bindfs git-core jq make nodejs npm procps-ng python3.12 sudo unzip which \
        docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin \
    && dnf clean all
COPY --from=harbour /ca/ca.crt /etc/pki/ca-trust/source/anchors/harbour.crt
RUN update-ca-trust
# The company's own copies of both clients, behind wrappers. The two in /usr/local/bin are what somebody once installed by hand.
RUN npm install --silent --prefix /opt/harbour @anthropic-ai/claude-code@2.1.358 @openai/codex@0.180.0 \
    && ln -s /opt/harbour/node_modules/.bin/claude /opt/harbour/node_modules/.bin/codex /usr/local/bin/
COPY clients /opt/harbour
RUN echo 'PATH=$PATH:/opt/harbour/bin' > /etc/profile.d/harbour.sh
CMD ["bash", "/lived-in/machine/boot.sh"]

# The same workplace as a whole system with its own kernel, for a virtual machine: with NFS, SELinux and systemd.
FROM workplace AS system
RUN dnf -y -q install kernel-core systemd openssh-server nfs-utils selinux-policy-targeted container-selinux policycoreutils dracut iproute \
    && dnf clean all \
    && cp /lib/modules/*/vmlinuz /boot/kernel \
    && dracut --force --no-hostonly --add-drivers "virtio_pci virtio_blk virtio_net ext4" /boot/first "$(ls /lib/modules)" \
    && ssh-keygen -A \
    && ssh-keygen -q -N '' -f /boot/key \
    && printf 'AuthorizedKeysFile /boot/key.pub\nPermitRootLogin yes\nUseDNS no\n' | cat - /etc/ssh/sshd_config > /tmp/sshd && mv /tmp/sshd /etc/ssh/sshd_config \
    && sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config \
    && systemctl enable sshd && systemctl disable docker && systemctl set-default multi-user.target \
    && printf '/dev/vda / ext4 defaults 0 0\n/dev/vdb /media ext4 ro 0 0\n' > /etc/fstab \
    && rm -rf /lived-in && ln -s /media/lived-in /lived-in

FROM ${ROCKY} AS vm
RUN dnf -y -q install qemu-kvm-core e2fsprogs openssh-clients iproute policycoreutils && dnf clean all
COPY --from=system / /system
COPY vm.sh /
CMD ["bash", "/vm.sh"]
