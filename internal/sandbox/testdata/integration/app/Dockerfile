FROM python:3.13-alpine
WORKDIR /srv
RUN echo "hello from the sandboxed target" > index.html
CMD ["python", "-m", "http.server", "8000"]
