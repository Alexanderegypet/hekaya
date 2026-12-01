FROM python:3.11-slim
RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg libraqm0 libfribidi0 libharfbuzz0b && rm -rf /var/lib/apt/lists/*
RUN useradd -m -u 1000 user
USER user
ENV HOME=/home/user PATH=/home/user/.local/bin:$PATH HK_DATA=/home/user/data
WORKDIR /home/user/app
COPY --chown=user requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=user . .
EXPOSE 10000
CMD ["sh","-c","exec gunicorn -b 0.0.0.0:${PORT:-10000} --workers 1 --threads 6 --timeout 300 app:app"]
