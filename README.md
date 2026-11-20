# lolog-auth

LOLog의 인증 서버예요. 이메일·소셜(구글·네이버) 가입과 로그인, 토큰 발급·갱신·로그아웃, 비밀번호 찾기, 탈퇴를 맡아요. 관리자의 회원 정지·강제 탈퇴도 이 서버가 처리해요.

> LOLog는 일상의 웃긴 대화를 백그라운드 녹음으로 모아, 이야기를 찾아 4컷 만화와 쇼츠로 만들어 주는 Android 서비스예요. 전체 구조는 [LOLog-2026 조직 README](https://github.com/LOLog-2026)에 있어요.

## 기술 스택

| 분류 | 기술 | 쓰는 곳 |
| --- | --- | --- |
| 언어·프레임워크 | Java 21, Spring Boot 4.1 (Web MVC, Validation) | REST API 서버 (`/auth`) |
| DB | PostgreSQL(배포 17, 로컬·테스트 latest), Spring Data JPA(Hibernate) | 회원, 소셜 계정 연결, 다시 가입을 막는 계정 |
| DB 변경 관리 | Flyway (V1~V4) | 표 구조를 번호 붙은 SQL로 순서대로 적용. 이력 표는 `flyway_schema_history_auth` |
| 캐시 | Redis(배포 7.4, 로컬 latest) | 리프레시 토큰, 가입·비밀번호 인증번호, 탈퇴·정지 표시 |
| 토큰 | Nimbus JOSE + JWT(spring-security-oauth2-jose), JWT(HS256) | 액세스 토큰 발급. lolog-api와 같은 비밀값으로 서명 |
| 비밀번호 | Spring Security Crypto(BCrypt) | 비밀번호는 해시만 저장 |
| 소셜 로그인 | 구글 ID 토큰 검증(구글 공개 키), 네이버 프로필 API | 앱이 받은 토큰을 서버가 직접 확인 |
| 메일 | Spring Mail, Gmail SMTP | 가입·비밀번호 찾기 인증번호 |
| 테스트 | JUnit, Testcontainers(PostgreSQL, Redis) | 진짜 PostgreSQL·Redis 컨테이너로 테스트 |
| 빌드·배포 | Maven, Docker, GitHub Actions, GHCR | `main` 머지 → 테스트 → 이미지 → 서버 배포 |

## 구조

```
앱 ──HTTPS──▶ 학교 Nginx ──▶ 우리 nginx ─┬─ /auth → lolog-auth (이 레포)
                                      └─ /api  → lolog-api

lolog-auth ──토큰 발급(HS256, JWT_SECRET 공유)──▶ 앱 ──Bearer 토큰──▶ lolog-api (서명만 확인)
lolog-auth ──Redis 탈퇴·정지 표시──▶ lolog-api가 같은 키를 읽어 바로 막음
lolog-auth ──/internal/users/{id}... (X-Internal-Token)──▶ lolog-api (데이터 삭제, 정지 알림)
```

- **토큰 두 개:** 액세스 토큰(JWT, 30분)과 리프레시 토큰(무작위 값, 14일)을 한 벌로 줘요. 액세스 토큰에는 `sub`(사용자 ID), `typ=access`, `role`(USER·ADMIN), `iat`, `exp`가 들어가요. lolog-api는 auth에 묻지 않고 서명만으로 확인해요.
- **리프레시 토큰은 Redis에:** DB 대신 Redis에 해시로 저장해요(`lolog:auth:refresh:{해시}`, 사용자별 묶음 `lolog:auth:user-refresh:{id}`). 갱신하면 옛 값을 지우고 새 한 벌을 줘서, 같은 리프레시 토큰은 한 번만 써요.
- **바로 막기:** 탈퇴·정지하면 그 회원의 리프레시 토큰을 모두 지우고, 남은 액세스 토큰은 Redis 표시(`lolog:auth:withdrawn:{id}`, `lolog:auth:suspended:{id}`)로 lolog-api가 바로 막아요. 30분 만료를 기다리지 않아요.
- **끝날 때까지 다시 부르기:** 탈퇴 데이터 삭제(`DELETE /internal/users/{id}`)와 정지·해제 알림은 요청 안에서 한 번 부르고, 실패하면 DB에 남겨 두었다가 1분마다 204가 올 때까지 다시 불러요. 서버가 다시 떠도 이어서 불러요.

### 주요 API

| 기능 | 주소 |
| --- | --- |
| 이메일 가입 | `POST /auth/email/code`(인증번호), `POST /auth/signup` |
| 로그인 | `POST /auth/login`(이메일), `POST /auth/social/{provider}`(google·naver) |
| 토큰 | `POST /auth/refresh`, `POST /auth/logout` |
| 비밀번호 | `POST /auth/password/reset/code`, `POST /auth/password/reset`, `POST /auth/me/password` |
| 내 정보·탈퇴 | `GET /auth/me`, `DELETE /auth/me` |
| 소셜 계정 연결 | `POST /auth/me/social/{provider}`, `DELETE /auth/me/social/{provider}` |
| 관리자 | `GET /auth/admin/users`, `POST·DELETE /auth/admin/users/{id}/suspend`, `DELETE /auth/admin/users/{id}` |
| 상태 확인 | `GET /auth/health` (DB·Redis에 붙으면 200, 아니면 503) |

## 패키지

기능(도메인) 단위로 나눴어요.

| 패키지 | 맡는 일 |
| --- | --- |
| `email` | 이메일 가입·로그인, 인증번호 메일(10분 유효, 60초 뒤 다시 보내기), 비밀번호 찾기·바꾸기 |
| `social` | 구글 ID 토큰·네이버 액세스 토큰 확인, 소셜 로그인·연결·해제 |
| `token` | 액세스 토큰 발급·확인, 리프레시 토큰 저장·갱신, 탈퇴·정지 표시 |
| `me` | 내 정보, 탈퇴, lolog-api 데이터 삭제 다시 부르기 |
| `admin` | 회원 목록, 정지·해제, 강제 탈퇴(다시 가입 막기), lolog-api에 정지 알리기 |
| `user` | 회원·소셜 계정·막은 계정 엔티티와 Repository |
| `common`, `health` | 공통 오류 응답, 개인 정보 없는 로그, `GET /auth/health` |

## DB

- 표는 `users`(회원), `social_accounts`(소셜 계정 연결), `banned_identities`(관리자가 탈퇴시킨 이메일·소셜 계정) 세 개예요. 설명은 마이그레이션 파일의 `COMMENT ON TABLE`에 있어요. `src/main/resources/db/migration/V1__init.sql` ~ `V4__admin.sql`.
- 한 번 적용한 마이그레이션은 고치지 않고 다음 번호 파일을 더해요.
- 배포에서는 lolog-api와 같은 DB·스키마를 쓰고, Flyway 이력 표만 나눠요(auth는 `flyway_schema_history_auth`, api는 `flyway_schema_history_api`). 로컬에서는 `lolog_auth` DB를 따로 둬요.
- 탈퇴는 소프트 삭제예요. `users.deleted_at`을 적고, lolog-api 데이터가 다 지워지면 `data_deleted_at`을 적어요.
- ERD는 [조직 README](https://github.com/LOLog-2026)의 `lolog-erd.png`를 보세요.

## 보안

- 비밀번호는 BCrypt 해시로만 저장해요.
- 리프레시 토큰은 원래 값이 아니라 해시로 Redis에 저장해요.
- 소셜 로그인은 이메일 제공 동의가 필수예요. 구글은 ID 토큰의 `aud`가 우리 웹 클라이언트 ID인지 보고, 네이버는 앱이 받은 액세스 토큰으로 네이버 프로필 API를 불러 확인해요.
- 정지된 회원은 로그인하면 403 `ACCOUNT_SUSPENDED`예요. 관리자가 탈퇴시킨 계정의 이메일·소셜 계정으로는 다시 가입할 수 없어요.
- 로그에 이메일 같은 개인 정보를 남기지 않아요.

## 로컬에서 띄우기

필요한 것: JDK 21, Docker. PostgreSQL·Redis는 lolog-api의 `compose.yaml`이 띄운 것을 같이 쓰고, DB만 `lolog_auth`로 따로 둬요.

```bash
# 1. lolog-api 폴더에서 PostgreSQL·Redis 띄우기
docker compose up -d

# 2. 처음 한 번 DB 만들기
docker compose -f <lolog-api 폴더>/compose.yaml exec postgres createdb -U myuser lolog_auth

# 3. 이 레포 폴더에서
cp .env.example .env          # POSTGRES_PASSWORD, JWT_SECRET, INTERNAL_TOKEN은 lolog-api .env와 같은 값
./mvnw spring-boot:run -Dspring-boot.run.profiles=local   # 포트 8081
```

- `JWT_SECRET`이 lolog-api와 같아야 여기서 받은 토큰이 lolog-api에서 통해요.
- `GOOGLE_WEB_CLIENT_ID`를 비워 두면 구글 로그인은 401이에요. 네이버는 서버에 넣을 키가 없어요.

### 인증번호 메일

- 로컬은 기본으로 메일을 보내지 않고, `POST /auth/email/code`를 부르면 인증번호를 콘솔에 찍어요(`[로컬 전용] 가입 인증번호: ...`).
- 실제로 보내 보려면 `.env`에서 `MAIL_LOG_ONLY=false`로 바꾸고 `MAIL_USERNAME`, `MAIL_PASSWORD`(Gmail 앱 비밀번호), `MAIL_FROM`을 넣어요.
- 배포(prod)는 늘 SMTP로 보내요. `MAIL_HOST`, `MAIL_PORT`, `MAIL_USERNAME`, `MAIL_PASSWORD`, `MAIL_FROM`이 없으면 서버가 뜨지 않아요.

## 테스트

```bash
./mvnw verify
```

Testcontainers가 PostgreSQL·Redis 컨테이너를 띄우므로 Docker가 켜져 있어야 해요.

## 배포

`main`에 머지하면 `.github/workflows/deploy.yml`이 돌아요.

1. `./mvnw verify`로 테스트
2. Docker 이미지를 만들어 `ghcr.io/lolog-2026/lolog-auth:<커밋 SHA>`로 올림
3. SSH로 서버의 `deploy auth <SHA>`를 불러 auth 컨테이너만 새로 띄움
4. 헬스체크(`/auth/health`)가 2분 안에 통과하지 못하면 이전 태그로 되돌림

서버 쪽 설정(compose, nginx, 배포 스크립트)은 [LOLog-infra](https://github.com/LOLog-2026/LOLog-infra) 레포에 있어요.

## 관련 문서

- API 명세·DTO·요구사항: [LOLog-docs](https://github.com/LOLog-2026/LOLog-docs)
- 메인 백엔드: [lolog-api](https://github.com/LOLog-2026/lolog-api)
- 앱: [lolog-app](https://github.com/LOLog-2026/lolog-app)
- 팀 작업 규칙: [CLAUDE.md](CLAUDE.md)
