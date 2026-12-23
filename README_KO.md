[English](./README.md) | [简体中文](./README_ZH.md) | [日本語](./README_JA.md) | [한국어](./README_KO.md) | [Español](./README_ES.md)

# Caelo

**배포 전에 자격 증명 노출, 데이터베이스 접근 설정, AI API 위험을 점검하세요.**

```bash
npx caelo .
```

프로젝트 폴더에서 실행하세요. 점(`.`)은 현재 폴더를 뜻합니다. 다른 폴더를 검사하려면 `npx caelo ./my-app`을 실행하세요.

Caelo는 Irth Labs가 만드는 무료 로컬 보안 CLI 및 MCP 서버입니다. MIT 라이선스이며 Node.js 18 이상이 필요합니다. 고정 규칙으로 프로젝트 파일을 읽고 소스 코드를 업로드하지 않으며 AI 모델을 호출하지 않습니다. npx를 처음 실행하면 npm 패키지를 내려받을 수 있습니다.

![합성 데모를 검사하는 Caelo](./docs/assets/caelo-demo.gif)

## 시작하기

발견한 비밀 값은 출력에서 가려집니다. JSON 형식의 보고서를 받으려면 `npx caelo . --json`을 실행하세요.

### Claude Code

```bash
claude mcp add caelo -- npx -y caelo --mcp
```

### Cursor

`.cursor/mcp.json`에 다음 설정을 추가하세요.

```json
{"mcpServers":{"caelo":{"command":"npx","args":["-y","caelo","--mcp"]}}}
```

## 검사 범위와 한계

기본 검사는 지원하는 공급자 키 형식, Git이 추적하는 환경 변수 파일, 행 수준 보안이 활성화되지 않은 Supabase 테이블, 속도 제한이나 시간 제한이 없는 AI 경로 등을 다룹니다. 지원 파일과 문맥에 한계가 있으므로 결과를 직접 검토해야 합니다.

Firebase 공개 규칙 등 일부 후보 검사는 기본으로 꺼져 있습니다. `CAELO_CANDIDATE_RULES`로 활성화할 수 있습니다. 전체 규칙과 기본 상태는 [영문 문서](./README.md#what-it-checks)를 확인하세요.

2026년 12월 10일 공개 프로젝트 300개에 대한 블라인드 검토에서 시간 제한 경고 33/40개와 속도 제한 경고 13/15개가 타당한 것으로 확인됐습니다. 다른 검사는 표본이 작아 정확도를 입증하지 못했습니다. 측정 설명은 `lib/candidate-rules.js`에 있습니다.

종료 코드는 0(critical 발견 없음), 1(critical 발견), 2(불완전한 검사 또는 내부 오류), 64(잘못된 사용법)입니다. 발견 사항이 없어도 안전하다는 증거는 아닙니다. 앱 자체를 실행하지 않습니다.

## 기여하기

도움이 됐다면 [GitHub 스타](https://github.com/irthlabs/caelo)를 남겨 주세요. 오탐, 버그, 새 규칙 제안은 Issue 템플릿으로 작성하세요. [기여 가이드](./CONTRIBUTING.md)에 따라 합성 데이터만 사용하고 실제 비밀 값과 고객 코드는 포함하지 마세요.

[MIT 라이선스](./LICENSE).
