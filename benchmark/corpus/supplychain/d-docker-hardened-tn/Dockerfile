FROM node:20.11-alpine AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM node:20.11-alpine AS runtime
ENV NODE_ENV=production PORT=3000
ARG DB_PASSWORD
ARG API_TOKEN=
ENV SESSION_SECRET=$SESSION_SECRET
ENV AUTH_URL=https://auth.example.com
WORKDIR /app
COPY --from=build /app/dist ./dist
RUN curl -fsSLo /tmp/tool.tgz https://example.test/tool.tgz \
    && echo "0000000000000000000000000000000000000000000000000000000000000000  /tmp/tool.tgz" | sha256sum -c -
USER node
CMD ["node", "dist/server.js"]
