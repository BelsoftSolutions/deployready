FROM python:3.12-slim
WORKDIR /app
ENV DB_PASSWORD=Xk9pQ2mZ7vL4Wr8N
ARG JWT_SECRET=fakeSigningSecret9f3a1c77d2
RUN useradd -m app
USER app
CMD ["python", "main.py"]
