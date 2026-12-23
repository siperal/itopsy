# syntax=docker/dockerfile:1
# The official Keycloak image plus the Itopsy sign-in theme.
FROM docker.io/library/node:22-alpine AS theme
# Keycloakify packages the theme as a JAR with Maven.
RUN apk add --no-cache maven
WORKDIR /theme
COPY theme/package.json theme/package-lock.json ./
RUN npm ci
COPY theme/ ./
RUN npm run build-theme
# License texts of the packages in the theme.
RUN mkdir /licenses && npm ls --omit=dev --all --parseable | tail -n +2 | sort -u | while read -r dir; do \
      name=${dir##*/node_modules/}; \
      for f in "$dir"/LICEN[SC]E* "$dir"/COPYING* "$dir"/NOTICE*; do \
        if [ -f "$f" ]; then mkdir -p "/licenses/$name" && cp "$f" "/licenses/$name/"; fi; \
      done; \
    done

FROM quay.io/keycloak/keycloak:26.8.3
COPY --from=theme /theme/dist_keycloak/itopsy-keycloak-theme.jar /opt/keycloak/providers/
COPY LICENSE NOTICE /licenses/itopsy/
COPY --from=theme /licenses /licenses/itopsy/theme
