# Codex Relay

按项目保存 Codex 的工作上下文。换电脑时，用加密包恢复选定的文件、个人偏好、项目 Memory、自定义 Skills 和历史文本，再从工作检查点继续。

## 当前版本

MVP 通过命令行手工选择 UTF-8 文本。导出先做泄密扫描，确认计划后用 age 加密、OpenSSH 签名。新机可以离线验证、导入、检索历史和生成新聊天的接手说明。项目文件与 Skills 会提取到新目录，供人工核对。

项目 UUID 与 ChatGPT 登录独立。Codex 使用目标机器自己的登录，用户确认目标账号有权处理待发送的资料。Git 分支、代码提交和远端权限仍通过 Git 管理。自动读取桌面历史、增量同步和原聊天 ID 的移交是后续工作。

## 安装

需要 Python 3.11+、age、age-keygen、支持签名的 OpenSSH 和带有 stdin 命令的 Gitleaks。当前在 macOS 上验证。

~~~bash
brew install age gitleaks
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
relay doctor
~~~

也可以在仓库根目录使用 PYTHONPATH=src python3 -m codex_relay --help，从源码运行。

- [在两台电脑之间保存和恢复一个项目](doc/mvp-usage.md)
- [产品需求、调研和方案评估](doc/product-requirements.md)

## 开发

代码位于 src/codex_relay/，回归测试位于 tests/，设计与使用文档位于 doc/。功能提交同步更新本页与相关使用说明。

~~~bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
~~~

测试会生成临时密钥和虚构项目。系统依赖齐全时运行真实加密和离线恢复用例。
