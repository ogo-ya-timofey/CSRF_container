# lr6_markin — раздельная демонстрация CSRF

В проекте сделаны три независимых сайта:

- `unsafe-site.js` — уязвимый банковский сайт без CSRF-защиты;
- `safe-site.js` — защищенный банковский сайт с CSRF-токеном;
- `attacker-site.js` — отдельный сайт злоумышленника, который отправляет POST-формы на оба сайта.

У уязвимого и защищенного сайтов нет общего кода состояния: разные JS-файлы, разные cookie, разные сессии, разные балансы, разные обработчики и разные таблицы в БД.

## Запуск через Docker Compose

```powershell
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml up -d --build
```

Адреса:

- уязвимый сайт напрямую: http://localhost:8181
- защищенный сайт напрямую: http://localhost:8182
- сайт злоумышленника напрямую: http://localhost:8183
- nginx-прокси для уязвимого сайта: http://localhost:8281
- nginx-прокси для защищенного сайта: http://localhost:8282
- nginx-прокси для сайта злоумышленника: http://localhost:8283
- Adminer: http://localhost:8184
- Prometheus: http://localhost:9090
- Grafana: http://localhost:3000

Grafana: `admin` / `admin`.

Adminer:

- System: PostgreSQL
- Server: db
- Username: markinuser
- Password: markinpassword
- Database: markindb

## Как проверить CSRF

1. Открыть http://localhost:8181 и выбрать пользователя из списка.
2. Открыть http://localhost:8182 и выбрать пользователя из списка.
3. Открыть http://localhost:8183.
4. Нажать «Атаковать уязвимый сайт». Результат откроется в новой вкладке: перевод пройдет, баланс на уязвимом сайте уменьшится.
5. Нажать «Атаковать защищенный сайт». Результат откроется в новой вкладке: запрос будет отклонен, баланс на защищенном сайте не изменится.

## Docker Hub и Kubernetes

Собрать и отправить образ:

```powershell
docker build -t ogoyatimofey/lr6_markin:1.0 .
docker push ogoyatimofey/lr6_markin:1.0
```

Развернуть Kubernetes:

```powershell
kubectl apply -f config.yaml
kubectl get pods
kubectl get svc
```

Проверка через port-forward:

```powershell
kubectl port-forward pod/markin-pod 8081:80
kubectl port-forward pod/markin-pod 8082:81
kubectl port-forward pod/markin-pod 8083:82
```

Адреса через port-forward:

- уязвимый сайт: http://localhost:8081
- защищенный сайт: http://localhost:8082
- сайт злоумышленника: http://localhost:8083
