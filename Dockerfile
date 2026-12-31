FROM node:22-alpine
WORKDIR /app
COPY server.js .
RUN npm init -y && npm install express mongoose express-session bcryptjs dotenv
USER node
CMD ["node", "server.js"]
