FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/srv \
    DATA_DIR=/data \
    BRANDING_DIR=/branding

WORKDIR /srv
# Time zone data, so TZ in .env is honoured
RUN apt-get update && apt-get install -y --no-install-recommends tzdata && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY .streamlit ./.streamlit
# Some hardened servers (umask 077) make files readable by their owner only.
# Make the program readable by the container's own user. Read-only: it can't change itself.
RUN chmod -R u=rwX,go=rX /srv/app /srv/.streamlit

# Run as an ordinary user, not root. 10001 is unlikely to match a person's
# account on the server, so no one there can read the data folder by accident.
RUN useradd --uid 10001 --create-home sophos && mkdir -p /data && chown sophos:sophos /data
USER sophos

EXPOSE 8501
CMD ["python", "-m", "app.web"]
