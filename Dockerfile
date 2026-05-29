FROM node:22-alpine

WORKDIR /app
ENV npm_config_audit=false \
    npm_config_fund=false \
    npm_config_registry=https://registry.npmjs.org/ \
    npm_config_update_notifier=false

COPY package*.json .npmrc ./
RUN npm install -g npm@11.16.0 \
    && if [ -f package-lock.json ]; then npm ci --omit=dev; else npm install --omit=dev; fi \
    && npm cache clean --force

COPY . .

EXPOSE 5000 5001 5002

CMD ["node", "unsafe-site.js"]
