FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN addgroup --system specter && adduser --system --ingroup specter specter
COPY pyproject.toml README.md LICENSE ./
COPY specter_api ./specter_api
RUN pip install --no-cache-dir .
USER specter
EXPOSE 8000
CMD ["uvicorn", "specter_api.main:app", "--host", "0.0.0.0", "--port", "8000"]
