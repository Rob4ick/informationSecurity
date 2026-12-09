# Защищённый REST API на Java

Учебный API профилей на Java 21, Spring Boot 3.5, Maven и PostgreSQL. Данные профиля включают идентификатор, логин и возраст.

## Локальный запуск

Нужны JDK 21 или новее, Maven 3.9 и запущенный Docker Desktop. Выполняйте команды в PowerShell 7 из каталога проекта. При первом запуске они создадут локальный `.env` со случайными значениями, которые будут повторно использованы при следующих запусках.

```powershell
if (-not (Test-Path -LiteralPath '.env')) {
    $dbPassword = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
    $jwtSecret = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    @("DB_PASSWORD=$dbPassword", "JWT_SECRET=$jwtSecret") | Set-Content -LiteralPath '.env'
}
Get-Content -LiteralPath '.env' | ForEach-Object {
    $name, $value = $_ -split '=', 2
    if ($name -in 'DB_PASSWORD', 'JWT_SECRET') {
        [Environment]::SetEnvironmentVariable($name, $value, 'Process')
    }
}
docker compose up -d --wait
mvn spring-boot:run
```

API слушает `127.0.0.1:8080`. При использовании установленного PostgreSQL задайте `DB_URL`, `DB_USER`, `DB_PASSWORD` и `JWT_SECRET` и запустите Maven. Приложение создаёт таблицу при запуске. После работы остановите приложение через Ctrl+C, а контейнер через `docker compose stop`. Сохраните `.env` для следующего запуска.

## Эндпоинты

| Метод и путь | Доступ | Ответ |
| --- | --- | --- |
| `POST /auth/register` | Открытый | `201`, созданный профиль |
| `POST /auth/login` | Открытый | `200`, `token`, `tokenType` и `expiresIn` |
| `GET /api/data?page=0&size=20` | JWT Bearer | `200`, страница профилей |

Логин чувствителен к регистру и ограничен 64 символами. Возраст должен быть целым числом от 0 до 150. Для регистрации нужен пароль от 12 символов и до 72 байт в UTF-8. Страница начинается с 0, размер страницы ограничен диапазоном 1–100.

## Проверка через curl

Выполните в другом окне PowerShell 7. Введите новый пароль для демонстрационного профиля.

```powershell
$base = 'http://127.0.0.1:8080'
$username = 'student-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$password = Read-Host 'Пароль (от 12 символов)' -MaskInput

@{ username = $username; password = $password; age = 21 } |
    ConvertTo-Json -Compress |
    curl.exe -sS -i --json '@-' "$base/auth/register"

curl.exe -sS -i "$base/api/data"

$login = @{ username = $username; password = $password } |
    ConvertTo-Json -Compress |
    curl.exe -fsS --json '@-' "$base/auth/login" |
    ConvertFrom-Json
Remove-Variable password
curl.exe -sS -i -H "Authorization: Bearer $($login.token)" "$base/api/data?page=0&size=20"
Remove-Variable login
```

Регистрация возвращает `201`, запрос списка без токена — `401`. Вход и запрос списка с токеном возвращают `200`.

## Защита

- JDBC передаёт логин, хеш, возраст и параметры пагинации отдельно от SQL через плейсхолдеры `?`. Схема PostgreSQL дополнительно ограничивает возраст и обеспечивает уникальность логина.
- `HtmlUtils.htmlEscape` экранирует логин при формировании ответа. API возвращает JSON и заголовок `X-Content-Type-Options: nosniff`.
- BCrypt с cost 12 формирует хеш с индивидуальной солью. Spring Security проверяет подпись JWT (HS256), издателя, аудиторию и временные поля. Токен действует 15 минут. Секрет подписи читается из окружения.

## Проверки Maven

- `mvn -B -ntp verify` собирает проект и запускает SpotBugs с FindSecBugs. HTML сохраняется в `target/reports/spotbugs.html`. Фильтр исключает информационное перечисление маршрутов `SPRING_ENDPOINT` для контроллера API.
- `mvn -B -ntp -Psca dependency-check:check` сканирует зависимости OWASP Dependency-Check. Отчёты HTML и JSON сохраняются в `target/reports/`. Ошибка сканирования или находка с CVSS от 7 останавливают сборку.
