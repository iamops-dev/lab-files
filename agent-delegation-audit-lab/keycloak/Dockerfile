# Keycloak 26.8.2, pinned by digest. Token exchange delegation (the act claim) is a PREVIEW feature: not for production.
FROM quay.io/keycloak/keycloak:26.8.2@sha256:b12c63c23040beff917078db3d32acfefae21383dc96362cd4b47dd7a9e3ec43
RUN /opt/keycloak/bin/kc.sh build --features=token-exchange-delegation,parameterized-scopes
ENV JAVA_OPTS_APPEND="-Xms64m -Xmx256m -XX:MaxMetaspaceSize=256m"
