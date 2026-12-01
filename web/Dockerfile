FROM python:3.11-slim

WORKDIR /app

# Install ping for the admin tool.
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . /app

# Create a non-root user and secure the log directory.
RUN useradd --system --no-create-home notesapp \
    && mkdir -p /var/log/notesapp \
    && touch /var/log/notesapp/app.log \
    && chown -R notesapp:notesapp /var/log/notesapp \
    && chmod 0750 /var/log/notesapp \
    && chmod 0640 /var/log/notesapp/app.log

USER notesapp

EXPOSE 5000

CMD ["python", "app.py"]
