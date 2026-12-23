# 09. 에테리아 로컬 보안 검증 및 제한적 모의 공격 사례

## 목적·대상·승인 범위

Aetheria의 보안 패치 이후 실제 Windows 환경에서 정적 애플리케이션을 구동하고, 합성 데이터를 이용해 방어 동작을 검증했다. [07. 의존성 조치·재검증](07-aetheria-remediation.md)의 SAST/SCA 이력과 구분되는 **실행 환경 검증**으로, 제한된 무해한 외부 입력·프레임 삽입 테스트다. 전체 침투 테스트, 실행형 공격 또는 취약점 악용을 완료한 것으로 해석하지 않는다.

- 대상: [Aetheria 원본 fcad4f8](https://github.com/kiana-42324/Aetheria/commit/fcad4f85e7f8c7d6d2d3b6457929fccf6d97585a)의 별도 새 Git 복제본과 빌드 산출물 `dist`.
- 환경: Windows PC의 전용 테스트 폴더. 기존 게임 데이터나 브라우저 프로필과 격리. 테스트용 HTTP 서버는 127.0.0.1에만 바인딩.
- Edge의 일회용 브라우저 세션에서 외부 요청과 서비스 워커를 차단했다.
- 범위 제한: 운영 서비스, 제3자 시스템, 실제 개인정보·기존 게임 세이브, 시스템 파일, 가용성 훼손, 실행형 악성 페이로드는 대상에서 제외. 원본 애플리케이션 코드와 패치는 변경하지 않았다.

## 환경·회귀 테스트

| 항목 | 실제 결과 |
|---|---|
| Git | 2.51.0.windows.2 |
| Node.js / npm | 24.12.0 / 11.6.2 |
| 브라우저 자동화 | playwright-core + Microsoft Edge (정확한 버전 미기록) |
| 의존성 설치 | `npm ci --ignore-scripts --no-audit --no-fund` 성공 |
| 이전 패치 확인 | lockfile·설치본 Vite 6.4.6, semver 6.3.2 일치 |
| 빌드 | `npm run build`: TypeScript 검사 및 Vite 빌드 성공, 모듈 1,602개 변환 |
| 기존 테스트 | `src/*.test.ts` 11개 각각 `node --import tsx` 실행, 종료 코드 모두 0 |
| 로컬 빌드 HTTP 응답 | 200 |

기존 테스트 파일: activityFlow, adventure, battle, engine, family, names, raceNames, reputation, shareMemories, talents, update. 회귀 테스트는 TypeScript 소스를 실행했으며 아래 브라우저 테스트는 빌드된 `dist`를 사용했다. 전체 의존성에 대한 최신 취약점 공지 대조와 새 SCA 검사는 이번 Windows 시험에서는 수행하지 않았다.

## 동적 검증: 6/6 예상 동작 확인

새 게임을 만들어 정상 합성 저장값을 준비했다. 저장 형식 오류 케이스의 경우 정상값에서 한 필드만 독립적으로 바꾸고 새로고침한 뒤 화면을 관찰했다.

| ID | 테스트 조건 | 기대 결과 | 실제 결과 |
|---|---|---|---|
| D01 | 정상 합성 저장값 | 이어하기 가능 | 서재의 이어하기 버튼 1개 |
| D02 | `log`가 배열이 아닌 객체 | 형식 거부 | 이어하기 버튼 0개 |
| D03 | `world` 길이가 6이 아닌 5 | 형식 거부 | 이어하기 버튼 0개 |
| D04 | `version`이 숫자 1이 아닌 문자열 | 형식 거부 | 이어하기 버튼 0개 |
| D05 | 합성 이름에 비실행 문자열 `<b>별</b>`를 넣고 이어하기 | 이름은 텍스트로만 렌더링 | 제목에 문자열 그대로 표시, DOM 직렬화 `&lt;b&gt;별&lt;/b&gt;`, 자식 `b` 요소 0개 |
| D06 | 독립된 빈 HTML에서 테스트 앱을 iframe으로 불러오기 | 테스트 환경의 프레임 제한 | Edge가 CSP `frame-ancestors 'none'` 위반으로 삽입 차단, 자식 프레임에 브라우저 오류 문서 표시 |

D02–D04 모두 새 인생 시작 버튼은 계속 표시되었다. 이는 UI에서 해당 저장값의 로드 거부를 확인한 것이며 저장값의 삭제·복구 여부까지 확인하지는 않았다. D05는 실행 코드 없는 마크업 문자열을 이름 한 곳에서만 검사했다. 전체 XSS 경로의 부재를 의미하지 않는다. D06은 테스트 서버가 추가한 헤더의 효과를 확인한 것이며 앱이 독립적으로 프레임 삽입을 방어한다는 증거가 아니다.

## 테스트 전용 서버의 HTTP 정책 (원본 설정 아님)

로컬 HTTP 200 응답에서 아래 값을 관찰했다. 헤더는 저장소 외부의 테스트 실행용 서버가 추가했다.

```http
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'
Referrer-Policy: no-referrer
X-Content-Type-Options: nosniff
```

별도 X-Frame-Options는 없었다. 브라우저의 프레임 삽입 차단과 외부 광고·폰트 요청 차단을 확인했다. 테스트용 정책의 `unsafe-inline`은 운영 환경을 위한 권장값이 아니다. 배포 서버의 헤더와 실제 외부 요청은 별도 확인이 필요하다.

## 코드 검토 및 개선 후보 (미검증 항목과 구별)

- **저장 데이터의 스키마 검증:** `src/storage.ts`의 `load()`는 버전, `stats`의 존재 여부, 세계 길이, 기록 배열 여부, 허용된 단계 등을 확인하고 예외 시 null을 반환한다. 현재 확인한 항목 외에도 중첩 필드, 정수/유한값, 범위 등을 명시적으로 검사하고 정상적인 마이그레이션 값을 보존하는 방식의 방어적 스키마 검증을 검토할 수 있다. 이 검토는 취약점 악용 성공 증거가 아니다.
- **클라이언트 상태 신뢰 경계:** 싱글플레이 앱의 브라우저 저장값은 플레이어가 제어하는 로컬 데이터다. 재화·능력치 변조 수용 여부는 시험하지 않았다. 향후 공개 순위, 경제 또는 멀티플레이를 구현한다면 서버에서 검증·계산하는 설계가 필요하다.
- **안전한 렌더링:** 이름의 React JSX 텍스트 표현에서 무해한 문자열이 이스케이프됨을 확인했다. src 검색에서 `dangerouslySetInnerHTML` 및 `innerHTML` 직접 사용은 확인하지 못했다. 향후 새 입력/URL/HTML 렌더링 경로를 추가할 때 동일 방식의 회귀 검증을 유지한다.
- **외부 스크립트 및 운영 헤더:** 원본 HTML의 외부 광고 스크립트와 CSS의 외부 폰트 참조를 확인했다. 테스트 서버의 차단을 운영 앱의 보호 조치로 오인하지 않도록 배포 구성을 별도로 점검하고, 필요한 외부 출처만 허용하는 정책 및 인라인 코드 제한을 검토한다.

위 사항은 개선 후보이며, confirmed exploitable vulnerability나 CVSS 등급을 부여하지 않았다. 정적 빌드에 SQL 처리 서버와 인증 경로가 없으므로 SQL injection/인증 우회 시험은 적용 대상에서 제외했다.

## 미검증 및 종료

실행형 XSS와 정책 우회, 게임 재화·능력치 범위 변조, 손상 저장값의 실제 복구, 장시간 게임 진행, Vite 개발 서버의 파일 접근 경계, 운영 사이트 보안 헤더는 수행하지 않았다. 6개 예상 결과는 해당 테스트 입력과 전용 운영 환경에 한정된다.

Aetheria 공개 요약: [security-validation-2026-12-23.md](https://github.com/kiana-42324/Aetheria/blob/4c2e15451b82c81028bce567553ffb07f9a9255d/docs/security-validation-2026-12-23.md).
