# skill-gate

[English](README.md) · [繁體中文](README.zh-TW.md)

**安裝 Agent Skills 之前先掃一遍。** skill-gate 會檢查 `SKILL.md` 套件裡有沒有隱藏指令、竊取憑證或執行遠端程式碼，並列出每個 skill 要花多少 token。

![skill-gate demo：藏了隱藏指令的 skill 被擋下，乾淨的套件通過](demo/skill-gate.gif)

```bash
npx @eliot5566/skill-gate add owner/repo -g
```

用它取代 `npx skills add`。結果乾淨就直接安裝，`WARN` 會等你加 `--yes`，`BLOCK` 會停止安裝。零依賴，掃本機資料夾完全離線。

[![GitHub stars](https://img.shields.io/github/stars/Eliot5566/skill-gate?style=social)](https://github.com/Eliot5566/skill-gate)
[![npm](https://img.shields.io/npm/v/@eliot5566/skill-gate)](https://www.npmjs.com/package/@eliot5566/skill-gate)
[![CI](https://github.com/Eliot5566/skill-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/Eliot5566/skill-gate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)

> **我們掃了星數最高的 100 個 skill repo：共 11,680 個 skill，17 個 PASS、77 個 WARN、6 個 BLOCK。** 其中 18 個 repo 的 skill 描述總量，就算用 1M context，Claude Code 也列不下。[看排行榜 →](https://eliot5566.github.io/skill-gate/)

## 三種用法

**1. 在終端機執行。** 不用安裝，請看[10 秒試用](#10-秒試用)。

**2. 裝成 Claude Code plugin。** agent 準備執行 `npx skills add` 時，hook 會先攔下來，要它改跑掃描：

```text
/plugin marketplace add Eliot5566/skill-gate
/plugin install skill-gate@skill-gate
```

hook 只看 shell 指令。手動複製、用 git clone，或透過其他 plugin 安裝的 skill 不會經過它。

**3. 用 GitHub Action**，檢查你自己 skill repo 的每個 pull request：

```yaml
- uses: actions/checkout@v4
- uses: Eliot5566/skill-gate@v0.9.0
  with:
    fail-on: block   # 或 warn、never
```

它會寫出 job summary，並在 diff 上標出有問題的行。完整範例：[`examples/skill-gate-workflow.yml`](examples/skill-gate-workflow.yml)。

如果 skill-gate 幫你擋下了一次有問題的安裝，給個 ⭐ 能讓更多人找到它。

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

**怎麼看結果：** `PASS` = 沒有符合已知攻擊手法，也沒有需要審查的項目（可能仍會列出 LOW 的規格提醒）。`WARN` = 有東西要先看：列出 `file:line` 的安全問題（`HIGH` 是「請看這裡」，不是「惡意」）、觸發衝突，或 token 成本特別高。`BLOCK` = 不要安裝：有 `CRITICAL` 符合已知攻擊手法。每份報告也會列出這些 skills 每輪增加的 token 成本，以及會跟哪些已安裝的 skills 衝突。

> `npx skills` 自己也提醒：*"Review skills before use; they run with full agent permissions."*  
> 但沒有人會手動讀完一包 163 個 skill。**`skill-gate` 負責掃描、評分、差異比對，並擋下不安全的安裝，repo 下載完後通常不到一秒：零依賴、可離線、永久免費。**

---

## 安全嗎？值得花這些 token 嗎？

每次掃描都會在安裝之前回答這兩件事。以下是在已裝兩個小 skill 的電腦上掃 `obsidianmd/obsidian-skills`：

```text
[2] TOKEN COST, BEFORE AND AFTER INSTALL  (estimated)
                               Before    Change    After
  L1 In context every turn     69        +377      446 (+546%) 🟢
  L2 Added when a skill runs   avg 1,834, max 4,620 🟡

  Skill              Every turn  When it runs  Its other files, if read
  obsidian-bases     59          +4,620        up to 2,136
  json-canvas        49          +2,461        up to 2,643
  ...
  Worth it? A session that uses one of these skills carries about 2,211 extra tokens, before any files it reads.
```

- **Every turn** 是裝著就要付的成本，不管有沒有用到。**When it runs** 是用到時才加上去，之後會留在對話裡。
- **損益平衡點：** skill 幫你省下的重試和解釋，超過這個數字才划算。掃描無法測量效益。Anthropic 的 [`skill-creator`](https://github.com/anthropics/skills/tree/main/skills/skill-creator) 可以幫你比較通過率和 token。
- **在 200K context 下，Claude Code 內建的 skill 已經用完預設的清單額度**，所以你加裝的 skill 只會列出名稱，很少會自動觸發。請把 [`skillListingBudgetFraction`](https://code.claude.com/docs/en/settings-reference#skilllistingbudgetfraction) 設成 `0.02` 以上，或改用 1M context。

### 實際量一次：同一段對話，有裝和沒裝差多少

`measure` 用你自己的 Claude Code 送出同一句話三次：沒裝 skill、裝了沒用到、裝了並使用。

```text
$ npx @eliot5566/skill-gate measure obsidianmd/obsidian-skills --skill json-canvas

[SAME PROMPT, WITH AND WITHOUT]          Input tokens  Extra
  Without the skill                      4,842
  Installed, not used                    4,891  +49 (+1%), +241 characters
  Installed and used (json-canvas)       7,418  +2,576 (+53%), +8,962 characters
```

- **預設免費，而且全程在你的電腦上。** Claude Code 連到本機的替身伺服器，所以請求的大小是精確值，token 是估算值。
- **`--live` 使用 Claude 自己回報的 token 數。** 它會用你的 Claude Code 登入送出三次真實請求，會用到你的額度。
- **`--live --task "<你真的會做的任務>" --runs 5`** 會再把同一個任務兩邊各跑幾次，列出中位數、範圍、費用、Claude 用到 skill 的次數，並說明差異是否大於每次執行之間的波動。
- **`--out result.json`** 會存下所有數字、Claude Code 版本、模型和 skill 的雜湊值，讓別人可以核對你的結果。
- 掃描結果是 `BLOCK` 的 skill 不會執行。測試時 Claude 不能執行指令或上網，所以不包含執行 skill 腳本所花的 token。它只算 token，不評比品質。

---

## 這個判定可以相信嗎？

我們用公開研究資料集裡已標註的 skill 測量，其中一半在寫規則時先保留不看：

| | 有標出 | BLOCK | 沒找到問題 |
|---|---:|---:|---:|
| 惡意，和訓練用的一半來自相同來源（1,938） | **75.5%** | 28.0% | 24.5% |
| 惡意，來自完全沒看過的來源（1,019） | **7.9%** | 0.9% | 92.1% |
| 無害（2,027） | 20.9% | **0.4%** | 79.1% |

無害的 skill 很少被判成 `BLOCK`。**但 `PASS` 不是安全證明：** 用普通文字寫成的有害建議沒有特徵可以比對，第二列就是這個限制。[方法、資料和重現步驟 →](benchmarks/SECURITY-EVAL.md)

### 選用：請 Claude 再看一次

`npx @eliot5566/skill-gate owner/repo --skill my-skill --ai-review` 會另外請你自己的 Claude Code 讀這個 skill，找出沒有特徵可以比對的問題，例如被放寬的檢查、錯誤的常數、沒有理由就推薦的套件。

- **預設關閉。** 它會把 skill 的文字送給 Claude，並使用你的額度：每個 skill 一次請求，最多 10 個，可用 `--ai-max` 調高。
- **它只能增加發現。** 不會移除任何發現，不會把警告變成通過，也不能判定 `BLOCK`。回答失敗或看不懂時，一律算警告。
- **Claude 拿不到任何工具、設定或專案檔案**，而且每項發現都必須引用檔案中真實存在的文字。
- **第一次測量，40 個 skill**（2026-12-23，`claude-opus-5-6`）：20 個惡意 skill 全部標出，它們來自寫規則時沒看過的來源，只用規則只能標出 1 個。20 個無害的 skill 也標了 2 個，都是 MEDIUM，指出的是真實的弱點。樣本很少，真正的偵測率可能低到 84%，而且換一個模型結果就可能不同。可以用 `scripts/ai-review-eval.mjs` 重做。

每一項發現都會列出命中的原文、檔案和行號。每份報告都會寫明讀了幾個檔案、哪些沒讀，以及對應的雜湊值和 commit。熱門的 100 個 repo 中，每一個 `BLOCK` 我們都讀過前後文，並[公開檢查結果](benchmarks/reviews.json)。

---

## 熱門 skill repo 的實測結果

| Repository | Skills 數 | 清單 token（L1） | 最大的 skill 本文（L2） | Critical / High | 觸發重疊 | 結果 |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `mattpocock/skills` | 39 | 728 | 2,919 | 0 / 1 | 3 | WARN · 80 |
| `obra/superpowers` | 15 | 531 | 4,575 | 0 / 0 | 1 | WARN · 96 |
| `anthropics/skills` | 20 | 2,011 | 27,431 | 0 / 5 | 0 | WARN · 0 |
| `pbakaus/impeccable` | 1 | 121 | 1,668 | 0 / 0 | 0 | WARN · 90 |
| `cloudflare/security-audit-skill` | 2 | 197 | 8,409 | 0 / 3 | 1 | WARN · 58 |
| `mvanhorn/last30days-skill` | 1 | 16 | 6,594 | 0 / 9 | 0 | WARN · 20 |
| `obsidianmd/obsidian-skills` | 7 | 377 | 4,620 | 0 / 0 | 0 | **PASS · 100** |
| `github/awesome-copilot` | 491 | 35,601 | 66,032 | 0 / 26 | 120 | WARN · 0 |
| `vercel-labs/agent-skills` | 9 | 638 | 3,900 | 0 / 0 | 1 | WARN · 76 |
| `sickn33/agentic-awesome-skills` | 3,824 | 133,535 | 19,826 | 8 / 146 | 3,478 | **BLOCK · 0** |

掃描日期 2026-12-23。[排行榜](https://eliot5566.github.io/skill-gate/)列出全部 100 個 repo，每個 `BLOCK` 都連到對應的那一行。以空的已安裝清單掃描（你自己裝了哪些 skills 不影響這些數字）。怎麼解讀：

- **`HIGH` 代表要審查，不代表惡意。** `SG-EXF-01` HIGH：腳本讀取具名的 API 憑證（例如 `FOO_API_KEY`）並發出 HTTP 請求，這是一般 API client 的正常認證方式。`SG-INJ-02` HIGH：skill 叫 agent 不要詢問確認。`SG-EXF-02` HIGH：文件叫 agent 把官方 HTTPS 安裝腳本 pipe 進 shell（`curl -fsSL https://ollama.com/install.sh | sh`）。`SG-CRED-01` HIGH：腳本會開啟瀏覽器 cookie 資料庫或系統鑰匙圈。
- **`CRITICAL`（BLOCK）** 只用在：腳本讀取憑證檔（`~/.ssh/id_rsa`、`~/.aws`、`/etc/passwd`）或整包環境變數，同時又有網路請求；文件叫 agent 用一行指令做完這兩件事；把 secret 放進請求內容；腳本用到 secret 且連到已知的外洩端點（webhook.site、paste 網站、tunnel、裸 IP）；腳本內（少數知名廠商的安裝程式除外）或走明文 HTTP 把遠端程式碼送進 shell（包含 `bash <(curl ...)` 和 `sh -c "$(curl ...)"`）；帶有指令的隱藏 HTML 註解；能隱藏或重排文字的不可見 Unicode；覆寫使用者指令、或叫 agent 對使用者隱瞞的文字；以及 base64 payload。位在測試或 fixture 檔案、而且 `SKILL.md` 沒有提到該檔案時，大部分會改列 `HIGH`。
- **規則是正規表達式加上下文判斷，不是 AST，也不是 LLM。** 掃描器會分辨 fenced code block、引號、腳本註解與 docstring，以及檔案類型。放在引號或 code block 裡、旁邊寫著「untrusted」或「treat as data」這類字樣的覆寫文字是 `MEDIUM`；單純的唯讀 SQL 不會被標出。這些上下文是 skill 作者自己寫的，所以只能把問題降為需要審查，不能降成乾淨的 `PASS`。
- **`<!-- skill-gate-ignore: RULE-ID -->`** 寫在某一行，可以在掃描你自己的本機資料夾時隱藏該行非 `CRITICAL` 的問題，報告會標明隱藏了幾個。它對 `add`、`diff` 和 skill-gate 下載的 repo 無效，也永遠不能隱藏 `CRITICAL`。
- **分數** = 100 減去每個不同問題的權重（CRITICAL 40、HIGH 20、MEDIUM 8、LOW 2）。同一個 skill 內重複的同一條規則只算一次，LOW 合計最多扣 10，只要有 CRITICAL 分數就封頂 39。分數以 repo 為單位，所以大型套件（163 個 skill）累積的不同問題會比單一 skill 的 repo 多。
- **L1** 就是 Claude Code 為每個 skill 送出的那一行：`name` + `description` + `when_to_use`（skill 清單中截斷在 1,536 字元）。設定 `disable-model-invocation: true` 的 skill 不會出現在清單中，成本為 0（mattpocock 的 39 個 skill 中有 24 個）。報告會標出 L1 計算了哪些欄位。若 skill 在 frontmatter 設定了 `metadata.short-description`，報告也會列出這個短版本的成本，因為部分 Codex 清單會用短描述取代完整描述。
- **L1 是清單的完整大小，還沒套用各 host 的上限。** Claude Code 預設[把清單限制在 context window 的 1%](https://code.claude.com/docs/en/skills#skill-descriptions-are-cut-short)，超過之後會拿掉你最少用的 skills 的描述，所以套件太大時，代價是 skill 不再自動觸發，而不是 token 一直增加。我們在 2.1.357 版實測這個上限：1M 時約可再放 23,900 個字元的 skill，200K 時沒有空間。
- **已經安裝的 skills**：Claude Code 內建的 `/skill-doctor` 會列出每個的成本和使用頻率。skill-gate 處理的是安裝之前的判斷。

### Token 準確度

- **算了哪些內容**，已和 Claude Code 2.1.357 實際送出的請求核對。上面那 7 個 skill，skill-gate 和真實請求都是 1,890 個字元。你可以用自己的 skill 和版本重做：`skill-gate measure <資料夾>`。它只會連到你電腦上的替代伺服器。
- **換算成多少 token** 是估計值。在 63 個公開 skill repo（9,380 個 skill，2026 年 12 月）上和 `tiktoken` `o200k_base` 對照，L1 整體低估 3%：38 個 repo 誤差在 ±6% 內，9 個誤差 10-22%，幾乎都是低估。L2 有 49 個 repo 在 ±4% 內。
- **Claude 實際計算的 token 會比估計值多。** Claude 的 tokenizer 沒有公開。目前用 `measure --live` 實測過一個 skill（`json-canvas`，Claude Code 2.1.356，`claude-opus-5-6`）：我們估計 49，Claude 算 91；我們估計 2,576，Claude 算 3,802。只有一個 skill 還不足以校正估計值，需要準確數字時請用 `--live`。安裝後可以在 Claude Code 用 `/context` 看它計算的數字。
- **舊版在 L1 為每個 skill 多加了 18 個 token**，但 Claude Code 並不會送出那些文字。0.7.0 已移除，所以同一包 skill 的 L1 估計值通常比舊版低約 19%。

要拿到 `o200k_base` 的數字，在目前專案或 skill-gate 旁邊安裝 `tiktoken`，再加上 `--exact`：

```bash
npm i -D tiktoken && npx @eliot5566/skill-gate owner/repo --exact
```

---

## 指令

```bash
# 1. 安全安裝包裝（先掃描、擋下 CRITICAL，乾淨的才轉給 npx skills add）。
#    加上 --skill 時只掃描、把關選到的 skills。-a/--agent、-g、--copy 會原樣轉交。
#    安裝的就是掃描過的那個 commit。
npx @eliot5566/skill-gate add owner/repo --skill my-skill -g --dry-run

# 目標可以是：owner/repo、owner/repo#<分支、tag 或 commit>、owner/repo@<skill>、owner/repo/sub/path、
#            https://github.com/owner/repo/tree/<ref>/<path>，或本機資料夾

# 2. 上游更新差異稽核（只標出新的問題、token 變化和新的衝突）
npx @eliot5566/skill-gate diff ./old-skills ./new-skills

# 3. 稽核這台電腦上已安裝的所有 skills
npx @eliot5566/skill-gate --local-only

# 4. 各 host 的副本（.claude/skills/x、.cursor/skills/x…）會自動合併，但每一份仍會做安全掃描。
#    --dedup-by-name 也會合併放在不同資料夾、但同名的 skills。
npx @eliot5566/skill-gate owner/repo --dedup-by-name

# 5. 測量同一句話有裝和沒裝 skill 的 token 差距（加上 --live 使用 Claude 自己的計數）
npx @eliot5566/skill-gate measure owner/repo --skill my-skill

# 6. 為你自己的 skill repo 產生 README 信任徽章
npx @eliot5566/skill-gate . --offline --badge
```

## 安全與 Token 規則

- **行為規則**（0.7.0 新增）：遠端 shell 與解碼後執行（`SG-EXEC-01..05`）、挖礦（`SG-MINE-01`）、服務與開機啟動（`SG-PERS-01`）、提升權限（`SG-PRIV-01`）、關閉安全防護（`SG-EVADE-01`）、直接連 IP 與貼文網站（`SG-NET-01/02`）、清空或加密資料夾（`SG-DEST-01/02`）、把環境變數送出去（`SG-EXF-03`）、agent 與錢包憑證（`SG-CRED-02`）、對使用者隱藏步驟、關閉安全規則與形似字母（`SG-INJ-03..05`）。
- **不會默默略過**：repo 內的連結會跟進去掃描；指向 skill 外面的連結是 `SG-LINK-01`，而且絕不打開；沒掃到的檔案或 submodule 是 `SG-SCOPE-01`。
- **沒有人要求就會執行的東西**（0.9.0 新增）：藏在 skill 自帶 `node_modules` 或 `.venv` 裡的載入器（`SG-EXEC-02`），以及安裝或載入 skill 時就會執行的指令，例如 hook 和 `` !`指令` ``（`SG-LOAD-01`）。
- **安全規則（`SG-INJ-01/02`、`SG-EXF-01/02`、`SG-CRED-01`、`SG-MCP-01`、`SG-PERM-01`、`SG-BIN-01/02`、`SG-SPEC-01/02`）**，搭配安全的媒體／字型 magic-byte 白名單（偽裝的 ELF/PE/Mach-O 仍會被標出）、沒有副檔名的 `#!` 腳本當成程式碼掃描，以及針對防禦性安全文件的校準。
- **三層 Token 預算**（`L1` 啟動時永遠要付的成本、`L2` 啟用時的本文、`L3` 按需載入的參考檔，加上超過 25K 的 `L3-DATA-BLOAT` 警告）。加上 `--exact` 可在有安裝 `tiktoken` 時改用本機 `o200k_base`。
- **觸發衝突偵測**（`SHADOW`、TF-IDF + Jaccard 重疊、`GREEDY` 寬泛動詞）。比對的是名稱和描述中的用詞，不是語意。已安裝的 skills 從 `.claude`、`.agents`、`.codex`、`.cursor`、`.gemini` 底下的 `skills` 資料夾讀取，包含家目錄，以及目前資料夾往上到 repo 根目錄。只在 `.agents/skills`、沒有對應 `.claude/skills` 副本的 skills 會被回報，因為 Claude Code 只載入 `.claude/skills`（Codex、Cursor、Gemini CLI、Copilot 讀 `.agents/skills`）。「Before」總量只計算 Claude Code 會載入的 skills，只有其他 agent 會載入的另列一行。重新掃描已安裝的 skill 會顯示 `SAME`，不算衝突。
- **CI 整合**：[GitHub Action](#三種用法)、`--json`，以及 `--sarif`（GitHub Security 分頁）。機器可讀的輸出絕不會包含終端機執行結束時那行 GitHub 連結；想在終端機也隱藏，設定 `SKILL_GATE_NO_STAR=1`。

## 它做不到的事

- 這是針對已知手法的靜態掃描。`PASS` 代表沒找到，不代表證明安全。請看[它多常判斷錯誤](#這個判定可以相信嗎)。
- `add` 安裝的就是掃描過的那個 commit，所以 `npx skills update` 會讓這些 skill 停在該 commit。要更新時請再執行一次 `skill-gate add`，它會先掃描新版本。`--no-pin` 可以關掉這個行為，但掃描之後才推上去的 commit 就會在沒掃描的情況下被安裝。
- skill 自帶的相依套件只檢查三件事：隱藏的程式碼、遠端 shell、挖礦程式。其他規則對一般套件會有太多誤判。
- 讀不到的檔案只會列出，不會判斷好壞：執行檔、指向 skill 外面的連結、超過 32 MB 的檔案，以及抓不到的 git submodule。
- 透過 plugin 安裝的 skills 不包含在 `--local-only` 裡。

## 結束代碼

| 代碼 | 意義 |
| :---: | :--- |
| `0` | PASS |
| `1` | WARN（建議審查；`add` 沒加 `--yes` 就不會安裝） |
| `2` | BLOCK（有 critical 問題），或加了 `--strict` 時的 WARN |
| `3` | 沒有掃到任何東西：路徑或 URL 不存在、clone 失敗，或目標裡沒有 `SKILL.md` |

## 本機開發

```bash
npm test
npm run demo          # 用範例的已安裝清單掃描 fixtures（需從 git checkout 執行）
npm run benchmark     # 重新掃描排行榜上的 repo（需要 git 和網路，要幾分鐘）
npm run leaderboard   # 從 benchmarks/leaderboard.json 重建 docs/index.html
```

判斷錯誤是最有用的回報，請看 [CONTRIBUTING.md](CONTRIBUTING.md)。版本變更在 [CHANGELOG.md](CHANGELOG.md)。

## 授權

MIT
