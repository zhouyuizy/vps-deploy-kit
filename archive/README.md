# archive — 上游文件存档

防止上游删档/改版，存档已验证版本的关键文件。

## x-ui 2.9.3

- `x-ui-linux-amd64-v2.9.3-official.tar.gz` — 官方 MHSanaei/3x-ui v2.9.3 Release 原包
  - 来源：https://github.com/MHSanaei/3x-ui/releases/download/v2.9.3/x-ui-linux-amd64.tar.gz
  - SHA256：`fd249b801f2c4f5e098c4ac2edf13362c621d3d1ccffa37a44bdd26b587e3640`
  - 大小：71,277,632 字节
  - 存放位置：本仓库 Releases 附件（文件过大不进 git 历史）
- 第三方 V2RaySSR 中文固定版 `v2.9.3-cn` 安装包经校验与官方原包**逐字节一致**
  （SHA256 相同），无需重复存档。马来西亚已部署的 x-ui/xray 二进制
  与官方 2.9.3 指纹一致（2026-12-14 验证）。
- `install-cn.sh` — 第三方中文安装脚本存档
  - 来源：https://raw.githubusercontent.com/V2RaySSR/3x-ui-cn-installer/main/install-cn.sh
  - SHA256：`d844f29470085e449a7b6f13f8ec0235e2017ab2b2d8699e16c6d283fa8c88a5`

## 使用存档部署

上游不可达时，把 Release 附件下载到新机器，校验 SHA256 后
解压到 `/usr/local/` 即可替代 install.sh 中的在线下载步骤。
