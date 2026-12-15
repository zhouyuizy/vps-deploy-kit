# vps-deploy-kit

一键部署一台带流量面板的 VPS 节点。所有第三方组件从官方原地址拉取、版本锁定；
所有密钥在目标机器上现场生成，只保存在目标机器，不进入本仓库。

## 部署前准备

- 全新 VPS：1 核 1G 内存起，Debian 12 或 13
- 商家防火墙放行：22、80、443、UDP 20000-20500（手搓式）；x-ui面板式另需面板随机端口段
- 一个域名，A 记录提前解析到 VPS 的公网 IP（证书申请要验证）
- root 登录权限

## 用法

```bash
git clone https://github.com/zhouyuizy/vps-deploy-kit.git
cd vps-deploy-kit
DOMAIN=example.com NODE_TYPE=sydney KOMARI_MODE=both bash install.sh
```

| 参数 | 可选值 | 说明 |
|---|---|---|
| `DOMAIN` | 域名 | 必须已解析到本机 |
| `NODE_TYPE` | `sydney` / `xui` | 手搓式 sing-box+HY2 双节点 / x-ui面板式 |
| `KOMARI_MODE` | `server` / `agent` / `both` / `none` | 探针服务端 / 客户端 / 两者 / 不装 |
| `KOMARI_SERVER` | 探针地址 | agent 模式必填 |
| `KOMARI_TOKEN` | 节点令牌 | agent 模式必填，在现有探针后台生成 |
| `REALITY_SNI` | 域名 | Reality 伪装目标，默认 ocsp2.apple.com |
| `PANEL_PASSWORD` | 密码 | 流量面板密码，留空自动生成 |

部署完成后汇总（节点链接、订阅、面板地址和密码）保存在 `/root/deploy-summary.txt`，
权限 600。保存好后建议删除该文件。

## 锁定版本（已验证组合）

| 组件 | 版本 | 官方来源 |
|---|---|---|
| sing-box | 1.14.8 | github.com/SagerNet/sing-box |
| Hysteria2 | 2.14.0 | github.com/apernet/hysteria |
| x-ui (3x-ui) | 2.9.3 | github.com/MHSanaei/3x-ui |
| Komari | 1.4.3 | github.com/komari-monitor/komari |

## 包含内容

- `install.sh` — 一键部署脚本（系统加固、Swap、BBR、fail2ban、证书自动续期）
- `panel/traffic-panel-sydney.py` — 流量面板（手搓式）
- `panel/traffic-panel-xui.py` — 流量面板（x-ui面板式）
- `panel/sni-sniffer.py` — SNI 嗅探（手搓式面板用）
- `panel/qrcodegen.py` — 二维码生成库

流量面板功能：实时连接分类筛选、IP 统计与风险判定、网站标注（本地名单自动更新）、
流媒体解锁检测、IP 拒绝/允许、强制重启、节点与订阅、二维码、硬件负载。

## 安全说明

- 本仓库不含任何密钥、令牌、订阅链接或服务器地址
- 部署生成的全部凭据只存在于目标机器的 `/etc/traffic-panel/config.json`（600）
  和 `/root/deploy-summary.txt`（600）
- SSH 建议部署后改为密钥登录并关闭密码登录
- x-ui 面板建议开启 TOTP 两步验证

## 状态

脚本已完成语法与逻辑检查，尚未在全新 VPS 上完整实测。
首次实测请盯着运行输出，卡住的步骤会有明确报错。
