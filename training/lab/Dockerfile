FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git poppler-utils graphviz plantuml fonts-dejavu-core fonts-liberation unzip \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir "scikit-learn==1.6.0" lightgbm xgboost matplotlib huggingface_hub tqdm polars "signify==0.7.1" pefile \
 && pip install --no-cache-dir "git+https://github.com/FutureComputing4AI/EMBER2024.git" "signify==0.7.1"
WORKDIR /lab
