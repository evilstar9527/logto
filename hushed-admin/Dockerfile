FROM node:24-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev --ignore-scripts
COPY server.mjs index.html dashboard.js ./
USER node
CMD ["node", "server.mjs"]
