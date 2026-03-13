FROM node:20-alpine

WORKDIR /app

# Copy package files and install dependencies
COPY package*.json ./
RUN npm config set legacy-peer-deps true && npm install

# Copy source code (this might be overridden by volume in docker-compose but needed for standalone build)
COPY . .

EXPOSE 3000

# Start Vite dev server
CMD ["npm", "run", "dev"]
