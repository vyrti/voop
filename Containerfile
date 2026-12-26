# Only packages a binary built on the host; no compiling in here.
# Build with scripts/build-image.sh: it cross-compiles with cargo zigbuild and
# uses target/image/ (just the binary) as the build context.
FROM scratch
COPY voop /voop
USER 65532:65532
EXPOSE 8080 8443/udp
ENTRYPOINT ["/voop"]
CMD ["serve"]
