FROM node:20-slim
WORKDIR /app
COPY package.json ./
COPY server.js ./
COPY public ./public
EXPOSE 8080
CMD ["node", "server.js"]
