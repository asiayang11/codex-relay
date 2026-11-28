# 两台电脑之间保存和恢复项目

## 1. 准备项目和密钥

在源机为项目生成一次 UUID。在另一台机器恢复同一项目时使用同一个 UUID。

~~~bash
relay new-project
~~~

在每台机器的私有加密磁盘上创建独立密钥目录。以下示例使用 ~/.config/codex-relay/keys，私钥文件只留在设备或批准的离线备份中。

~~~bash
umask 077
mkdir -p ~/.config/codex-relay/keys
chmod 700 ~/.config/codex-relay/keys
age-keygen -o ~/.config/codex-relay/keys/identity.txt
age-keygen -y ~/.config/codex-relay/keys/identity.txt
ssh-keygen -t ed25519 -f ~/.config/codex-relay/keys/signing
ssh-keygen -lf ~/.config/codex-relay/keys/signing.pub
~~~

源机需要目标机的 age 公钥。目标机需要源机的 OpenSSH 签名公钥文件 signing.pub，通过独立的可信渠道核对指纹。把源机公钥保存成单独的文件，避免和目标机自己的签名公钥混淆。需要在源机也能读回时，添加源机的 age 公钥作为第二个接收者。如果要准备备用恢复身份，预先加入其 age 公钥，并把私钥与备份包分开保管。

## 2. 在源机预览和发布

在项目中准备要带走的记录。示例选用 handoff/ 下的三份手工整理的项目资料、一份历史文本、一个 Skill 目录和一个项目文件。历史文本从自己有权访问的聊天手工复制。项目 Memory 与偏好请按条核实后再纳入。团队资料以项目的可移交范围为准。

~~~bash
export PROJECT_ID='替换成此项目的 UUID'
export RECIPIENT='替换成目标机的 age 公钥'
export SOURCE_ROOT='/绝对路径/源项目'
export TRANSPORT='/绝对路径/已存在的传输目录'

relay export "$SOURCE_ROOT" --project "$PROJECT_ID" --recipient "$RECIPIENT" \
  --output "$TRANSPORT" \
  --preferences handoff/preferences.md --memory handoff/memory.md \
  --handoff handoff/checkpoint.md --history handoff/previous-chat.txt \
  --skill .agents/skills/project-review --file src/example.py
~~~

预览列出文件、大小和发布目录。检查内容与接收者后，以相同参数重新运行，附上签名私钥和预览给出的完整计划哈希。

~~~bash
relay export "$SOURCE_ROOT" --project "$PROJECT_ID" --recipient "$RECIPIENT" \
  --output "$TRANSPORT" \
  --preferences handoff/preferences.md --memory handoff/memory.md \
  --handoff handoff/checkpoint.md --history handoff/previous-chat.txt \
  --skill .agents/skills/project-review --file src/example.py \
  --signing-key ~/.config/codex-relay/keys/signing \
  --approve '替换成预览给出的完整计划哈希'
~~~

只有经过确认的发布会在目录生成一个随机命名的 .relay 包。传输这个包和项目 UUID。项目文件引用均使用相对路径，目录迁移不会改变快照身份。预览后选定资料、接收者或发布目录有变化时，重新执行预览。

## 3. 在目标机离线恢复

目标机保留自己的 age 私钥，签名公钥来自已核验的源设备。资料库默认位于 macOS 用户目录的 Library/Application Support/Codex Relay/catalog.sqlite。按组织保管时，通过全局 --store 参数指定各自的私有资料库。SQLite 和提取后的文件是明文，应放在 FileVault 或其他获准的加密卷上。

~~~bash
export PROJECT_ID='与源机相同的 UUID'
export PACKAGE='/绝对路径/已收到的备份.relay'
export SIGNER='/绝对路径/已核对的源机签名.pub'
export IDENTITY="$HOME/.config/codex-relay/keys/identity.txt"

relay verify "$PACKAGE" --project "$PROJECT_ID" --identity "$IDENTITY" --signer "$SIGNER"
relay import "$PACKAGE" --project "$PROJECT_ID" --identity "$IDENTITY" --signer "$SIGNER"
relay list --project "$PROJECT_ID"
relay search --project "$PROJECT_ID" '最近决定'
relay show --project "$PROJECT_ID" handoff/previous-chat.txt
relay continue --project "$PROJECT_ID"
relay restore --project "$PROJECT_ID" --parent '/绝对路径/已存在的私有恢复目录'
~~~

同一项目有多份快照时，search、show、continue、restore 需要附上 list 所示的 --snapshot 完整 ID。包可以重复导入，已存在的快照不会新增。

先从 Git 准备检查点记录的代码版本，再比对恢复目录的 project-files 和 skills-review。确认签名来源、脚本内容及依赖后，按对应项目路径启用 Skill。把 continue 输出中适合目标工作区处理的内容复制到新 Codex 聊天。历史全文通过 search 或 show 单独查询。

## 当前限制

- 每个包是一份完整快照，支持最多 256 个 UTF-8 文本文件、单项 2 MiB、总计 32 MiB。含二进制资源的 Skill 目录暂时无法完整打包。
- Gitleaks 和本地规则会阻断可识别的凭据及异常扫描。发布前仍需核对资料归属和敏感字段。
- Relay 直接处理用户选定的项目文本。Codex 的原生会话、登录态和内部数据由 Codex 自己管理。
- 更新、冲突合并、删除同步、自动账号隔离采集与双机灾备认证仍按 [PRD](product-requirements.md) 分阶段实现。
