FROM python:3.11-slim

# Set working directory
WORKDIR /app

COPY requirements/shared.txt requirements/guard.txt ./requirements/
RUN pip install --no-cache-dir -r requirements/guard.txt

COPY detrackify_guard.py .
COPY wsgi.py .
COPY gunicorn.conf.py .
COPY guard/ ./guard/
COPY services/ ./services/
COPY common/ ./common/
COPY extras/docker-entrypoint.sh .
COPY templates/ ./templates/
COPY resources/ ./resources/
COPY minify_js.py .

# Minify JavaScript files during build and remove rjsmin
RUN pip install --no-cache-dir rjsmin && python minify_js.py && pip uninstall -y rjsmin

# Create non-root user for security
RUN useradd --create-home --shell /bin/bash detrackify && \
    chown -R detrackify:detrackify /app

# Make entrypoint script executable
RUN chmod +x docker-entrypoint.sh

# Switch to non-root user
USER detrackify

# Expose the default port
EXPOSE 9090

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import requests; requests.get('http://localhost:9090/guard/health', timeout=5)" || exit 1

# Use entrypoint script to handle environment variables
ENTRYPOINT ["./docker-entrypoint.sh"] 