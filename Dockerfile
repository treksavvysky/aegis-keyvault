FROM python:3.12-slim AS tools

ARG TARGETARCH
ARG SOPS_VERSION=3.13.3
ARG AGE_VERSION=1.4.0

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && case "${TARGETARCH:-amd64}" in \
         amd64) \
           SOPS_SHA256="e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b"; \
           AGE_SHA256="63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd"; \
           ;; \
         arm64) \
           SOPS_SHA256="53b0abacd38ef1b12a66d6c100956691b9cefce018d91f81e73ddf7438b94d77"; \
           AGE_SHA256="2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436"; \
           ;; \
         *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
       esac \
    && ARCH="${TARGETARCH:-amd64}" \
    && curl -fsSL "https://github.com/getsops/sops/releases/download/v${SOPS_VERSION}/sops-v${SOPS_VERSION}.linux.${ARCH}" -o /tmp/sops \
    && echo "${SOPS_SHA256}  /tmp/sops" | sha256sum -c - \
    && install -m 0755 /tmp/sops /usr/local/bin/sops \
    && curl -fsSL "https://github.com/FiloSottile/age/releases/download/v${AGE_VERSION}/age-v${AGE_VERSION}-linux-${ARCH}.tar.gz" -o /tmp/age.tar.gz \
    && echo "${AGE_SHA256}  /tmp/age.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/age.tar.gz -C /tmp \
    && install -m 0755 /tmp/age/age /usr/local/bin/age \
    && install -m 0755 /tmp/age/age-keygen /usr/local/bin/age-keygen \
    && rm -rf /tmp/sops /tmp/age /tmp/age.tar.gz

FROM python:3.12-slim

WORKDIR /app

COPY --from=tools /usr/local/bin/sops /usr/local/bin/sops
COPY --from=tools /usr/local/bin/age /usr/local/bin/age
COPY --from=tools /usr/local/bin/age-keygen /usr/local/bin/age-keygen

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8000

CMD ["sh", "-c", "alembic upgrade head && uvicorn services.aegis.main:app --host 0.0.0.0 --port 8000"]
