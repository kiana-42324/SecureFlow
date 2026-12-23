# 07. 에테리아 의존성 취약점 조치·재검증 사례 (2026-12-22)

> 2026-12-22의 격리 검증 기록이다. 2026-12-23 사용자 요청에 따라 원본 GitHub에 반영하고 원격 main 재검사까지 완료했다. 아래의 '미반영' 표현은 12-22 당시 상태를 나타낸다. [원본 반영 결과](#2026-12-23-원본-반영-및-게시-후-재검증) 참조. 별도 운영 배포 및 실제 공격·재현은 수행하지 않았다.

## 검토 및 조치
기준 커밋 `7045d132b87e25da54b32fe978105c2a25c330d7`의 package-lock.json에 포함된 개발/빌드 의존성에 대해 OSV 결과와 GitHub의 보안 공지에 기재된 영향·수정 버전을 대조했다.

| 구성요소 | 기존 | 조치 버전 | 공개 공지 |
|---|---|---|---|
| Vite | 6.4.4 | 6.4.6 | [GHSA-8g5g-mxqh-grgj](https://github.com/vitejs/vite/security/advisories/GHSA-8g5g-mxqh-grgj), [GHSA-p4f5-76q4-ffq7](https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7) |
| semver (transitive) | 6.3.1 | 6.3.2 | [GHSA-rfgr-cjwv-66j6](https://github.com/advisories/GHSA-rfgr-cjwv-66j6) |

이들은 빌드/개발 도구에 관한 후보로, 현재 정적 운영 사이트가 개발 서버나 공격 경로를 외부에 노출한다는 증거는 없다. 따라서 위험도는 공급망 보안 및 개발 환경 기준으로 검토하고 수정했다. npm 업데이트는 기존 semver 범위를 유지하고 package-lock.json만 변경했다.

로컬 수정 커밋: `19363e2169967d5b12ccd0024ae5df268f69a3aa`. [검토용 패치](../examples/aetheria/dependency-remediation.patch)는 기준 소스에서 `git apply --check`로 적용 가능 확인. 다른 저장소에 자동 패치를 적용하거나 공개 저장소를 변경하지 않았다.

## 검증 결과
| 지표 | 기준 | 수정 사본 |
|---|---:|---:|
| Semgrep CE 후보 (3개 제한 규칙) | 0 | 0 |
| OSV-Scanner 신규/기존 후보 | 3 | 0 |
| OSV 실행 | 성공 (발견 exit 1), 3.011s | 성공 exit 0, 2.485s |
| SecureFlow gate (SAST/SCA) | 기준선 | PASS / PASS |

동일 검사기·규칙·scope에서 기준 및 수정 사본을 다시 실행했다. PostgreSQL 17.12와 FastAPI를 이용해 실제 네 검사 보고서를 저장하고, SCA 비교에서 신규 0·미관찰 3·지속 0을 확인했다. 세 항목 각각 수정 및 테스트 근거를 기록한 뒤 수동 재검증 처리하여 3개 해결 상태, 정책 PASS를 확인했다. **이는 격리된 수정 사본에 대한 결과이지 원본 배포의 조치 완료가 아니다.**

### 회귀 테스트 (수정 사본)
- npm ci 성공
- npm test: 엔진 테스트 PASS, 144개 생애 완료
- activityFlow 테스트: PASS, 시드 10,000개 중 추가 이벤트 5,004회
- TypeScript + Vite 프로덕션 빌드: PASS, Vite 6.4.6
- 실제 서비스 변경·배포 없음

상세 원본 스캐너 산출물은 reports/ 로컬에만 보존했다. 취약점이 탐지되지 않는다는 결과는 스캐너 DB와 범위에 한정되며 모든 보안 문제의 부재를 증명하지 않는다.

## 2026-12-23 원본 반영 및 게시 후 재검증

사용자 요청에 따라 기존 검증 패치만 원본 Aetheria 저장소의 main에 적용했다. 원본 최신 HEAD가 검증 기준 커밋과 동일함을 확인한 뒤 새 사본에서 패치의 적용 가능 여부 및 Git 객체를 확인했다. 기존 범위를 유지하며 의존성 두 항목만 수정하고, 공개 원본에는 일반적인 변경·검증 기록만 남겼다.

| 추적 항목 | 값 |
|---|---|
| 원본 기준 | `7045d132b87e25da54b32fe978105c2a25c330d7` |
| 검증 패치 blob | `fb1206f816d3f55669b86b549195a7414e134e6b` |
| 수정 lockfile blob | `69662e82a36ba050d2aa6aee9e6442cf20f172b0` |
| 로컬 검증 커밋 | `ff563cbfaf007de70ccc39338640a9d3523c02dd` |
| 원격 코드 수정 커밋 | [08bdb9c](https://github.com/kiana-42324/Aetheria/commit/08bdb9c0e93164cbff8c73d2d7e277245247b922) |
| 검증·원격 코드 트리 (동일) | `f58821c322a7969856d79ac1519ddb1f74c5ea66` |
| 최종 main (공개 기록 포함) | [fcad4f8](https://github.com/kiana-42324/Aetheria/commit/fcad4f85e7f8c7d6d2d3b6457929fccf6d97585a) |

[원본 Aetheria 검증 문서](https://github.com/kiana-42324/Aetheria/blob/fcad4f85e7f8c7d6d2d3b6457929fccf6d97585a/docs/security-remediation-2026-12-23.md). 기존 main에서 fast-forward 방식으로 두 커밋을 게시했으며 원격 HEAD와 blob을 확인했다. 이후 원격 main을 다시 fetch하여 실제 게시된 커밋의 clean worktree에서 검사했다.

### 재검사 결과 (2026-12-23)

| 동일 설정 | 기준 원본 | 수정 사본 | 게시 후 원격 main |
|---|---:|---:|---:|
| Semgrep CE 1.190.0 (3개 제한 규칙) | 0 | 0 | 0 |
| OSV-Scanner 2.8.1 (npm lockfile) | 3 | 0 | 0 |
| OSV exit code | 1 (발견) | 0 | 0 |
| SAST/SCA 신규 위험 정책 | 기준선 | PASS / PASS | PASS / PASS |

- OSV 실행 시간: 기준 2.522초, 수정 사본 2.331초, 게시 후 2.546초. 모든 실행이 성공 상태이며 원본 main의 최신 스캔에서 새 HIGH/UNKNOWN 후보도 0.
- Vite 6.4.6, semver 6.3.2를 lockfile에서 확인. Node v24.24.0 / npm 11.21.3.
- npm ci 성공(쓰기 가능한 캐시로 재시도); 엔진 테스트(144개 생애), activityFlow(추가 이벤트 5,004/10,000) 포함 `src/*.test.ts` 총 11/11개 PASS.
- TypeScript 검사 및 Vite 프로덕션 빌드 PASS. 로컬 빌드 산출물 HTTP index/JS/CSS 모두 200. 실제 브라우저 시각 테스트는 하지 않았다.
- 원격 main의 소스와 lockfile 반영 완료. 별도의 운영 사이트 배포, 공격 재현 및 운영 버전 확인은 수행하지 않았다.

이 변경은 이전 격리 검증에서 원본 저장소 조치 및 재검증 단계로 이어진 사례다. 원시 스캔 결과·소스 스니펫은 Git에 게시하지 않는다. 스캔 결과는 검사 시점·DB·규칙 범위에 한정된다.
