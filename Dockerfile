FROM node:22-slim
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY . .
ENV DATA_FILE=/data/data.json
RUN mkdir -p /data
CMD ["node", "server.js"]
