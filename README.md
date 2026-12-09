# Защищённый REST API

Лабораторная работа № 1 по информационной безопасности. Разработка защищённого REST API с интеграцией в CI/CD.

Проект использует Java 21, Spring Boot 4.2.0, Maven и PostgreSQL 17. Пользователь регистрируется с логином, паролем и возрастом, получает JWT при входе и запрашивает список профилей. В ответах API передаются только открытые поля профиля и токен входа.

## Запуск

Нужны JDK 21 или новее, Maven 3.9+, Docker Compose, Bash и OpenSSL. В Windows откройте Git Bash. Выполняйте команды из каталога проекта, где лежат `pom.xml` и `compose.yml`.

```bash
bash scripts/init-env.sh
# При первом запуске создаёт .env с двумя случайными секретами.
docker compose up -d --wait
set -a
source .env
set +a
mvn spring-boot:run
```

- API доступен по адресу `http://127.0.0.1:8080`. В IntelliJ можно запустить `lab.infosec.secureapi.SecureApiApplication`, указав каталог проекта как рабочую папку.
- Docker публикует PostgreSQL по адресу `127.0.0.1:55432`. База и пользователь называются `secure_api`. При запуске Spring Boot создаёт таблицу через [schema.sql](src/main/resources/schema.sql).
- Compose и Spring Boot читают один `.env`. В нём хранятся пароль PostgreSQL и `JWT_SECRET` — Base64 от минимум 32 случайных байт. `.env` исключён из Git. Сохраняйте его для повторных запусков. Смена ключа JWT аннулирует выданные токены.
- Для внешней БД задайте `DB_URL`, `DB_USER` и `DB_PASSWORD`. Для смены HTTP-порта используйте `APP_PORT`.
- Остановите приложение через Ctrl+C, а контейнер через `docker compose stop`. Данные PostgreSQL сохраняются в томе `postgres-data`.

## API

| Метод | Путь | Доступ | Успешный результат |
| --- | --- | --- | --- |
| POST | `/auth/register` | Публичный | `201 Created`, созданный профиль |
| POST | `/auth/login` | Публичный | `200 OK`, JWT и срок действия |
| GET | `/api/data?page=0&size=20` | JWT в заголовке `Authorization: Bearer` | `200 OK`, список профилей |

Логин уникален, чувствителен к регистру и содержит от 1 до 64 символов. Сервер отклоняет логины из одних пробелов и логины с управляющими символами. Возраст при регистрации — целое число от 0 до 150. Пароль при регистрации должен содержать от 12 до 72 символов и занимать не более 72 байт в UTF-8. Для входа используйте логин в исходном виде.

Нумерация страниц начинается с `0`, размер страницы — от `1` до `100`. По умолчанию `page=0` и `size=20`. Список доступен любому аутентифицированному пользователю.

### Примеры запросов через curl

Выполните команды в другом окне Git Bash при запущенном API.

```bash
curl -i http://localhost:8080/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"username":"leonard","password":"Change-me-2026!","age":21}'

curl -i http://localhost:8080/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"leonard","password":"Change-me-2026!"}'

# Подставьте значение token из предыдущего ответа.
TOKEN='ВСТАВЬТЕ_ТОКЕН'
curl -i http://localhost:8080/api/data \
  -H "Authorization: Bearer $TOKEN"

# Должен вернуть 401.
curl -i http://localhost:8080/api/data
```

| Ответ | Пример JSON |
| --- | --- |
| Регистрация | `{"id":1,"username":"leonard","age":21}` |
| Вход | `{"token":"…","tokenType":"Bearer","expiresIn":900}` |
| Список | `[{"id":1,"username":"leonard","age":21}]` |

API возвращает `400` при некорректном JSON, данных или параметрах страницы, `401` при неверных учётных данных, отсутствующем или недействительном JWT и `409` при занятом логине. Ошибки валидации передают общий код `invalid_request` без данных запроса и подробностей исключения.

## Меры защиты

### SQL-инъекции (OWASP A03:2021)

[UserRepository.java](src/main/java/lab/infosec/secureapi/UserRepository.java) выполняет запросы через `JdbcTemplate` и передаёт логин, хеш пароля, возраст, лимит и смещение через параметры `?`. Текст SQL в каждом запросе задан заранее. PostgreSQL применяет ограничение `UNIQUE` к логину и `CHECK` к возрасту.

### XSS (OWASP A03:2021)

Логин хранится в базе в исходном виде. Для ответа регистрации и списка профилей `HtmlUtils.htmlEscape` кодирует специальные символы. Например, `A < B & C` возвращается как `A &lt; B &amp; C`. API отдаёт `application/json` и защитные заголовки `X-Content-Type-Options: nosniff` и `Content-Security-Policy`. При отображении ответа в браузере передавайте строки в текстовые узлы, например через `textContent`.

### Аутентификация и контроль доступа (OWASP A07:2021, A01:2021)

- [ApiController.java](src/main/java/lab/infosec/secureapi/ApiController.java) сохраняет результат `BCryptPasswordEncoder(12)` с индивидуальной случайной солью. `PasswordEncoder.matches` проверяет пароль при входе. Для неизвестного логина выполняется проверка фиктивного BCrypt-хеша, чтобы уменьшить различие во времени ответа. Оба случая неверных учётных данных возвращают `401`.
- При успешном входе сервер выдаёт JWT, подписанный алгоритмом HS256. `sub` содержит ID пользователя, `iss` — `secure-rest-api`, `aud` — `profiles-api`. Поля `iat` и `exp` задают время выдачи и окончания действия. Токен действует 900 секунд.
- [SecurityConfig.java](src/main/java/lab/infosec/secureapi/SecurityConfig.java) настраивает цепочку фильтров Spring Security Resource Server. Она принимает JWT из заголовка `Authorization`, проверяет подпись с фиксированным HS256, издателя, аудиторию и обязательные поля. Истечение срока проверяется без дополнительного допуска по времени.
- Публичный доступ разрешён к двум методам `POST /auth/register` и `POST /auth/login`. Для `GET /api/data` нужна аутентификация. Остальные прикладные маршруты запрещены. Сессии не создаются. Исключение из CSRF-проверки задано только для регистрации и входа. Защищённый запрос передаёт токен явно в заголовке.

## Тестирование

Функциональные проверки выполнены через `curl` на запущенном API с PostgreSQL. Сценарий выше воспроизводит регистрацию, вход и доступ к защищённому ресурсу.

| Проверка | Полученный результат |
| --- | --- |
| Регистрация нового пользователя | `201`, профиль создан |
| Повторная регистрация с тем же логином | `409` |
| Регистрация с дробным возрастом | `400` |
| Вход с неверным паролем | `401` |
| Успешный вход | `200`, выдан JWT на 900 секунд |
| Список с действительным токеном | `200`, профиль присутствует в списке |
| Запрос списка без JWT и с недействительным JWT | `401` в обоих случаях |
| Размер страницы больше 100 | `400` |
| Специальные символы в логине | Экранированы в регистрации и списке |

## SAST и CI

Команда `mvn -B -ntp verify` собирает проект и запускает SpotBugs Maven Plugin 4.10.5.0 с FindSecBugs 1.14.0. Отчёт сохраняется в `target/reports/spotbugs.html`. Локальная проверка завершилась успешно с нулём предупреждений после применения [фильтра](config/spotbugs-exclude.xml). Он исключает информационную отметку `SPRING_ENDPOINT` только для `ApiController`.

Для CI сохраните конфигурацию ниже как `.github/workflows/ci.yml` в корне репозитория. Она запускает проверки при каждом `push`, `pull_request` и вручную. Задания завершаются ошибкой при срабатывании настроенных порогов. Шаги загрузки сохраняют сформированные отчёты и при ошибке проверки.

<details>
<summary>Содержимое .github/workflows/ci.yml</summary>

```yaml
name: Java security checks

on:
  push:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  sast:
    name: SAST (SpotBugs)
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
        with:
          persist-credentials: false
      - uses: actions/setup-java@b6effb05e454b25005698d916606bdc6ffcbf961 # v5
        with:
          distribution: temurin
          java-version: '21'
          cache: maven
      - run: mvn -B -ntp verify
      - name: Upload SpotBugs report
        if: ${{ !cancelled() }}
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7
        with:
          name: sast-spotbugs
          path: target/reports/spotbugs.html

  sca:
    name: SCA (OWASP Dependency-Check)
    runs-on: ubuntu-latest
    timeout-minutes: 40
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
        with:
          persist-credentials: false
      - uses: actions/setup-java@b6effb05e454b25005698d916606bdc6ffcbf961 # v5
        with:
          distribution: temurin
          java-version: '21'
          cache: maven
      - run: mvn -B -ntp -Psca dependency-check:check
      - name: Upload Dependency-Check reports
        if: ${{ !cancelled() }}
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7
        with:
          name: sca-dependency-check
          path: target/reports/dependency-check-report.*
```

</details>

## SCA

OWASP Dependency-Check 13.0.0 подключён в профиле Maven `sca`. Он проверяет зависимости по данным NVD, формирует HTML и JSON и завершает сборку ошибкой при CVSS от 7 или сбое сканирования. Профиль использует публичные выгрузки NVD. Дополнительный источник Sonatype OSS Index отключён.

Первый запуск SCA на Spring Boot 3.5.16 выявил уязвимые версии Spring Framework, Spring Security, Tomcat и PostgreSQL JDBC. Для устранения находок проект переведён на Spring Boot 4.2.0 с Spring Framework 7.1, Spring Security 7.2 и PostgreSQL JDBC 42.7.14. Tomcat обновлён до 11.0.30. [Выпуск Spring Boot 4.2.0](https://spring.io/blog/2026/11/19/spring-boot-4-2-0-available-now/), [бюллетени Tomcat 11](https://tomcat.apache.org/security-11.html), [бюллетени PostgreSQL JDBC](https://jdbc.postgresql.org/security/).

```bash
mvn -B -ntp -Psca dependency-check:check
```

Отчёты сохраняются в `target/reports/dependency-check-report.html` и `target/reports/dependency-check-report.json`. После обновления локальный повторный запуск Dependency-Check 13.0.0 завершился успешно. В отчёте 0 находок. Для сдачи зафиксируйте итоговый статус SCA по запуску в Actions.

## Материалы и сдача

| Пункт ТЗ | Материал |
| --- | --- |
| Ссылка на публичный репозиторий с кодом | [Rob4ick/informationSecurity](https://github.com/Rob4ick/informationSecurity) — адрес локального `origin`. Для сдачи проверьте, что репозиторий открывается без авторизации. |
| Описание проекта, API и мер защиты | Этот `README.md`. |
| Скриншот SAST из Actions | После запуска добавьте скриншот задания **SAST (SpotBugs)** и отчёта из артефакта `sast-spotbugs`. |
| Скриншот SCA из Actions | После запуска добавьте скриншот задания **SCA (OWASP Dependency-Check)** и отчёта из артефакта `sca-dependency-check`. |
| Ссылка на последний успешный pipeline | Добавьте адрес конкретного запуска, в котором успешно завершились оба задания. |

Скриншоты можно сохранить как `docs/evidence/sast-actions.png` и `docs/evidence/sca-actions.png` и вставить в README. Для отчёта используйте результаты проверок своего репозитория.

## Контрольные вопросы

1. **Почему BCrypt вместо SHA-256?** Обычный SHA-256 вычисляется быстро. BCrypt добавляет индивидуальную соль и настраиваемую стоимость проверки, поэтому перебор паролей обходится дороже. Уникальная соль мешает использовать заранее вычисленные таблицы и искать одинаковые пароли по совпадающим хешам.
2. **Чем отличаются SAST, DAST и SCA?** SAST исследует исходный код или байткод без запуска приложения. DAST проверяет поведение работающего приложения, отправляя ему запросы. SCA сопоставляет зависимости с данными об известных уязвимостях. В проекте SpotBugs используется для SAST, Dependency-Check — для SCA, а `curl` — для функциональных проверок.
3. **Как проверяется JWT?** Токен состоит из заголовка, полезной нагрузки и подписи. Первые две части кодируются Base64URL и доступны для чтения. При обработке запроса сервер проверяет подпись и ограничения полей токена. Изменение подписанных полей нарушает подпись.
4. **Зачем проверять зависимости?** Дефект сторонней библиотеки может затронуть приложение даже при корректной реализации его собственного кода. SCA обнаруживает опубликованные уязвимости прямых и транзитивных зависимостей и помогает определить, какие версии нужно обновить.

## Источники

- [OWASP Top 10:2021](https://top10.owasp.org/2021/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [Документация Spring Boot по конфигурации](https://docs.spring.io/spring-boot/reference/features/external-config.html)
- [Spring Security Resource Server JWT](https://docs.spring.io/spring-security/reference/servlet/oauth2/resource-server/jwt.html)
- [JWT Introduction](https://www.jwt.io/introduction)
- [Параметры Maven-плагина OWASP Dependency-Check](https://dependency-check.github.io/DependencyCheck/dependency-check-maven/configuration.html)
- [Синтаксис GitHub Actions](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax)
