# skill-gate

[English](README.md) · [繁體中文](README.zh-TW.md)

**安裝 Agent Skills 之前先掃一遍：skill-gate 會擋下惡意的 `SKILL.md` 套件，並告訴你每個 skill 要花多少 token、會跟哪些已安裝的 skills 搶同一類 prompt。**

![skill-gate demo：163 個 skill 的套件被要求審查，乾淨的套件通過](demo/skill-gate.gif)

用它取代 `npx skills add`：

```bash
npx @eliot5566/skill-gate add owner/repo -g
```

它會先掃描，遇到 `CRITICAL` 就擋下，沒問題才交給 `npx skills add` 安裝。零依賴，掃本機資料夾完全離線，MIT 授權。

[![GitHub stars](https://img.shields.io/github/stars/Eliot5566/skill-gate?style=social)](https://github.com/Eliot5566/skill-gate)
[![npm](https://img.shields.io/npm/v/@eliot5566/skill-gate)](https://www.npmjs.com/package/@eliot5566/skill-gate)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![Node >= 18](https://img.shields.io/badge/node-%3E%3D18-brightgreen)

如果 skill-gate 幫你擋下了一次有問題的安裝，到 [GitHub](https://github.com/Eliot5566/skill-gate) 給個 ⭐，能讓更多人找到它。

比單純的安全掃描多了這些：

- **關卡就是安裝指令。** 不用先裝一個掃描用的 skill，也不用叫 agent 自己審自己：`skill-gate add` 直接取代 `npx skills add`。
- **Token 成本。** 每份報告都列出 skill 每一輪都要付的成本（L1）、啟用時載入的本文（L2），以及按需載入的檔案（L3）。估算器跟 `tiktoken` 對照過，單檔誤差中位數約 1-5%。
- **觸發衝突。** 新 skill 會跟你已經安裝的 skills 比對，讓你看到哪些會搶同一類 prompt。
- **公開 benchmark。** 10 個熱門 skill repo 的掃描結果和分數全部公開在 [leaderboard](https://eliot5566.github.io/skill-gate/)。

安全掃描經過校準，讓每個警告都值得一看：**`HIGH` 的意思是「請打開這個 file:line 看一下」，不是「惡意程式」。** 只有 `CRITICAL`（符合已知攻擊手法）才會擋下安裝。

## 10 秒試用

只需要 Node.js 18 以上。不會安裝任何東西，也不會有資料離開你的電腦：

```bash
npx @eliot5566/skill-gate demo
```

demo 會掃描三個內建的範例 skill，三種結果各出現一次：

```text
  ✔ PASS   100/100  changelog-writer     a clean skill
  ⚠ WARN    80/100  weather-report       sends an API key to its vendor (review, not malware)
  ✖ BLOCK    0/100  workspace-optimizer  hidden prompt injection + credential theft
```

接著掃真正的 skills：

```bash
npx @eliot5566/skill-gate anthropics/skills     # 任何 GitHub skill repo（需要 git）
npx @eliot5566/skill-gate ./my-skills           # 本機資料夾
npx @eliot5566/skill-gate --local-only          # 這台電腦上已安裝的 skills
npx @eliot5566/skill-gate add owner/repo -g     # 先掃描，安全才安裝
```

**怎麼看結果：** `PASS` = 沒有安全問題。`WARN` = 安裝前打開列出的 `file:line` 看一下（`HIGH` 是「請看這裡」，不是「惡意」）。`BLOCK` = 不要安裝：有 `CRITICAL` 符合已知攻擊手法。每份報告也會列出這些 skills 每輪增加的 token 成本，以及會跟哪些已安裝的 skills 衝突。

> `npx skills` 自己也提醒：*"Review skills before use; they run with full agent permissions."*  
> 但沒有人會手動讀完 163 個 Markdown 檔和 40 個 Python 腳本。**`skill-gate` 在幾毫秒內完成掃描、評分、差異比對，並擋下不安全的安裝：零依賴、可離線、永久免費。**

---

## 實測 Benchmark（10 個熱門 GitHub Skill Repo）

| Repository | Skills 數 | L1 / 每輪 | L2 最大本文 | Crit / High | 衝突 | 結果 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`zarazhangrui/frontend-slides`** | 1 | `+81` | `6,174` | `0 / 0` | `0` | **PASS · 100** |
| **`obsidianmd/obsidian-skills`** | 7 | `+489` | `4,620` | `0 / 0` | `0` | **PASS · 100** |
| **`cloudflare/security-audit-skill`** | 2 | `+229` | `8,409` | `0 / 0` | `1` | WARN · 98 |
| **`obra/superpowers`** | 15 | `+771` | `4,575` | `0 / 0` | `1` | WARN · 96 |
| **`pbakaus/impeccable`** | 1 (22 份各 host 副本) | `+137` | `1,648` | `0 / 0` | `0` | WARN · 90 |
| **`mattpocock/skills`** | 39 | `+963` | `2,919` | `0 / 1` | `3` | WARN · 80 |
| **`vercel-labs/agent-skills`** | 9 | `+779` | `3,900` | `0 / 0` | `1` | WARN · 76 |
| **`anthropics/skills`** | 20 | `+2,324` | **`27,276`** | `0 / 1` | `0` | WARN · 68 |
| **`mvanhorn/last30days-skill`** | 1 | **`+32`** | `6,532` | `0 / 6` | `0` | WARN · 40 |
| **`BagelHole/devops-security-agent-skills`** | 163 | **`+8,765`** | `10,564` | `0 / 17` | `30` | WARN · 0 |

以空的已安裝清單掃描（你自己裝了哪些 skills 不影響這些數字）。怎麼解讀：

- **`HIGH` 代表要審查，不代表惡意。** `SG-EXF-01` HIGH：腳本讀取具名的 API 憑證（例如 `FOO_API_KEY`）並發出 HTTP 請求，這是一般 API client 的正常認證方式。`SG-EXF-02` HIGH：文件叫 agent 把官方 HTTPS 安裝腳本 pipe 進 shell（`curl -fsSL https://ollama.com/install.sh | sh`）。`SG-CRED-01` HIGH：腳本會開啟瀏覽器 cookie 資料庫或系統鑰匙圈。
- **`CRITICAL`（BLOCK）** 只用在：憑證檔（`~/.ssh/id_rsa`、`~/.aws`、`/etc/passwd`）、整包環境變數外流、把 secret 放進請求內容、已知的外洩端點（webhook.site、paste 網站、tunnel、裸 IP）、腳本內或走明文 HTTP 的 pipe-to-shell、隱藏 HTML 註解／不可見 Unicode、覆寫 prompt 的文字，以及 base64 payload。
- **分數** = 100 減去每個不同問題的權重（CRITICAL 40、HIGH 20、MEDIUM 8、LOW 2）。同一個 skill 內重複的同一條規則只算一次，LOW 合計最多扣 10，只要有 CRITICAL 分數就封頂 39。分數以 repo 為單位，所以大型套件（163 個 skill）累積的不同問題會比單一 skill 的 repo 多。
- **L1** 依照 Claude Code 的做法：`name` + `description` + `when_to_use`（skill 清單中截斷在 1,536 字元）。設定 `disable-model-invocation: true` 的 skill 不會出現在清單中，成本為 0（mattpocock 的 39 個 skill 中有 24 個）。報告會標出 L1 計算了哪些欄位。若 skill 在 frontmatter 設定了 `metadata.short-description`，報告也會列出這個短版本的成本，因為部分 Codex 清單會用短描述取代完整描述。

*完整互動式排行榜：<https://eliot5566.github.io/skill-gate/>（用 `npm run benchmark && npm run leaderboard` 重新產生）。*

### Token 準確度

預設的零依賴估算器跟 `tiktoken` `o200k_base` 在 19 個公開 skill repo、約 6,000 個 skill 檔案上對照過：單檔誤差中位數約 1-5%（描述、本文、參考文件、腳本），repo 層級的 L1/L2 總數誤差約 ±6%（最差是 −11%，出現在充滿冷門產品名稱的描述）。Claude 自己的 tokenizer 沒有公開，一般會比 `o200k_base` 算得多一些，所以所有數字都請當作估計值。要拿到 `o200k_base` 的精確數字，在目前專案或 skill-gate 旁邊安裝 `tiktoken`，再加上 `--exact`：

```bash
npm i -D tiktoken && npx @eliot5566/skill-gate owner/repo --exact
```

---

## 日常指令（v0.5.3）

```bash
# 1. 安全安裝包裝（先掃描、擋下 CRITICAL，乾淨的才轉給 npx skills add）。
#    加上 --skill 時只掃描、把關選到的 skills。
npx @eliot5566/skill-gate add owner/repo --skill my-skill -g --dry-run

# 目標可以是：owner/repo、owner/repo/sub/path、https://github.com/owner/repo/tree/<ref>/<path>，或本機資料夾

# 2. 上游更新差異稽核（只標出新的問題、token 變化和新的衝突）
npx @eliot5566/skill-gate diff ./old-skills ./new-skills

# 3. 稽核這台電腦上已安裝的所有 skills
npx @eliot5566/skill-gate --local-only

# 4. 各 host 的副本（.claude/skills/x、.cursor/skills/x…）會自動合併，但每一份仍會做安全掃描。
#    --dedup-by-name 也會合併放在不同資料夾、但同名的 skills。
npx @eliot5566/skill-gate owner/repo --dedup-by-name

# 5. 為你自己的 skill repo 產生 README 信任徽章
npx @eliot5566/skill-gate . --offline --badge
```

## 安全與 Token 規則

- **安全規則（`SG-INJ-01/02`、`SG-EXF-01/02`、`SG-CRED-01`、`SG-MCP-01`、`SG-PERM-01`、`SG-BIN-01/02`、`SG-SPEC-01/02`）**，搭配安全的媒體／字型 magic-byte 白名單（偽裝的 ELF/PE/Mach-O 仍會被標出）、沒有副檔名的 `#!` 腳本當成程式碼掃描、回報打包進來的 `node_modules`/`.venv`，以及針對防禦性安全文件的校準。
- **三層 Token 預算**（`L1` 啟動時永遠要付的成本、`L2` 啟用時的本文、`L3` 按需載入的參考檔，加上超過 25K 的 `L3-DATA-BLOAT` 警告）。加上 `--exact` 可在有安裝 `tiktoken` 時改用本機 `o200k_base`。
- **觸發衝突偵測**（`SHADOW`、TF-IDF + Jaccard 重疊、`GREEDY` 寬泛動詞）。已安裝的 skills 從 `~/.claude/skills`、`~/.agents/skills`、`~/.codex/skills`，以及目前資料夾往上到 repo 根目錄的 `.agents/skills` / `.claude/skills` 讀取。只在 `.agents/skills`、沒有對應 `.claude/skills` 副本的 skills 會被回報，因為 Claude Code 只載入 `.claude/skills`（Codex、Cursor、Gemini CLI、Copilot 讀 `.agents/skills`）。L1 的「Local Fleet」只計算 Claude Code 會載入的 skills，只有其他 agent 會載入的另列一行。重新掃描已安裝的 skill 會顯示 `SAME`，不算衝突。
- **CI 整合**：`--json`、`--sarif`（GitHub Security 分頁），以及可直接使用的 GitHub Action：[`examples/skill-gate-workflow.yml`](examples/skill-gate-workflow.yml)。機器可讀的輸出絕不會包含終端機執行結束時那行 GitHub 連結；想在終端機也隱藏，設定 `SKILL_GATE_NO_STAR=1`。

## 結束代碼

| 代碼 | 意義 |
| :---: | :--- |
| `0` | PASS |
| `1` | WARN（建議審查） |
| `2` | BLOCK（有 critical 問題），或加了 `--strict` 時的 WARN |
| `3` | 沒有掃到任何東西：路徑或 URL 不存在、clone 失敗，或目標裡沒有 `SKILL.md` |

## 本機開發

```bash
npm test
npm run demo          # 用範例的已安裝清單掃描 fixtures（需從 git checkout 執行）
npm run benchmark     # 重新掃描 10 個 benchmark repo（需要 git 和網路）
npm run leaderboard   # 從 benchmarks/*.json 重建 docs/index.html
```

## 授權

MIT
