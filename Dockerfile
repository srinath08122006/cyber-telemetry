FROM python:3.11-slim

WORKDIR /app

# Install system dependencies (including git/build-essential if packages require compiling)
RUN apt-get update && apt-get install -y \
    build-essential \
    curl \
    software-properties-common \
    && rm -rf /var/lib/apt/lists/*

# Copy and install python packages
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source code
COPY . .

# Expose default API and Streamlit ports
EXPOSE 8000
EXPOSE 8501

# Command is overridden in docker-compose
CMD ["python", "api/main.py"]
