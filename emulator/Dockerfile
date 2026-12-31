FROM public.ecr.aws/amazonlinux/amazonlinux:2023-minimal@sha256:115cd96018a95d1e173735e9f947986b0fe2bd6015e4e3f6e9dea9130f303c65
ARG TARGETARCH
# AWS offers only the newest package, so the version cannot be fixed. The signature can: this is the
# key 98BC F336 A3BE 53B7 34E9 67C5 2E5B F49B D940 F624, which AWS names in the emulator's guide.
COPY aws-publishing.asc /tmp/
RUN case "$TARGETARCH" in arm64) a=aarch64 ;; amd64) a=x86_64 ;; *) exit 1 ;; esac \
    && curl -fsSLo /tmp/aws-emulator.rpm \
       "https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/latest/aws-emulator-$a.rpm" \
    && mkdir /tmp/keys && rpm --dbpath /tmp/keys --import /tmp/aws-publishing.asc \
    && rpm --dbpath /tmp/keys -K /tmp/aws-emulator.rpm | grep -qx '/tmp/aws-emulator.rpm: digests signatures OK' \
    && rpm -i /tmp/aws-emulator.rpm && rm -r /tmp/aws-emulator.rpm /tmp/keys /tmp/aws-publishing.asc \
    && mkdir -p /home/emulator && chown 1000 /home/emulator
USER 1000
ENV HOME=/home/emulator
ENV PATH=/opt/aws-emulator/bin:$PATH
ENTRYPOINT ["aws-emulator", "-b", "0.0.0.0", "--telemetry", "off"]
