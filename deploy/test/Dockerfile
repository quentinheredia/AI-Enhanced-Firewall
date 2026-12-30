# A Docker host to try the stack on.
FROM docker:29-dind
RUN apk add --no-cache bash ethtool iproute2 iproute2-tc openssl python3 \
 && mkdir -p /etc/docker && echo '{ "ip-forward-no-drop": true }' > /etc/docker/daemon.json
