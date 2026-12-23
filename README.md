# convert-sub

把本机 SubConverter 的结果和手工维护的客户端节点合成两份订阅：Mihomo 的 `clash.yaml`、sing-box 的 `sing-box.json`。从已有站点迁移时可继承原来的订阅路径，客户端只需刷新。

这是定时运行的文件生成器。它不管理代理服务端，不接收任意外部 URL，也不需要数据库或常驻 API。只使用原生节点时不需要 SubConverter。

## 安装

适用于使用 cron 的 Debian / Ubuntu。需要 Python 3、PyYAML 和 sing-box 校验器。推荐同时安装 Mihomo 校验器。用 Caddy 分发时，先确认 Caddy 的运行用户和组。脚本不下载二进制文件，也不会改动已有站点、Tunnel 或防火墙。

在已经克隆的仓库目录执行：

```bash
sudo apt-get install -y python3 python3-yaml cron
sudo bash install.sh
sudoedit /etc/convert-sub/config.yaml
```

默认 Web 组为 `caddy`，使用其他组时执行 `sudo WEB_GROUP=实际组名 bash install.sh`。重复安装只升级程序和示例，不覆盖已有私有配置。真实配置只放在服务器上，权限为 `600`。所有配置项见 [config.example.yaml](config.example.yaml)。

1. `site` 填客户端实际使用的域名，不带协议、路径或末尾斜杠。
2. `sing_box`、`mihomo` 使用校验器的绝对路径。没有 Mihomo 的兼容环境可明确设置 `mihomo: null`，此时仍检查两份清单和 sing-box 配置，但不执行 Mihomo 内核检查。
3. 配置下方任意一种节点来源，或同时使用两种。不要把示例地址、占位符当作真实节点。
4. 在发布前先运行 `sudo /usr/local/sbin/convert-sub --check`。成功只代表配置可生成且通过已启用的检查，不代表节点可连接。

### 来源一：已有本机转换器

如果已经有链接文件和 SubConverter，取消示例中 `legacy` 一节的注释：

```yaml
legacy:
  source_dir: /var/www/s
  source_url: "http://127.0.0.1:8088/s/"
  converter_port: 25500
  expected_count: 4
```

`source_dir` 下必须恰好有一个匹配 `*/*.txt` 的文件。程序把相对路径附在对应的回环地址后交给本机转换器。若已有固定的本机文件 URL，可省略 `source_dir`，直接将 `source_url` 写成完整地址。源文件和转换接口无需对公网开放。

`expected_count` 是原始节点数，不包括 IPv6 派生入口和额外节点。增减旧源节点时一并修改，防止部分转换失败导致订阅缺项。兼容 VLESS、Hysteria2、TUIC 和 Shadowsocks。

### 来源二：直接维护节点

按示例填入 `nodes`，支持 VLESS-REALITY（Vision）和 Hysteria2。只填写客户端参数，不要提供服务器私钥。Hy2 默认使用正常的 TLS 证书校验；如需固定证书，两种客户端的参数应分别填写：

- `certificate_fingerprint`：Mihomo 使用的完整证书指纹，64 位十六进制。
- `public_key_pin`：sing-box 使用的证书公钥摘要，Base64 编码。

这两个值不能互换。新节点的认证信息只进入服务器私有配置与生成的订阅，不写入旧链接文件。

### 可选：添加 IPv6 入口

`ipv6_variants` 按 `type` 和 `from` 唯一匹配原节点，沿用端口、认证和 TLS 身份，只改变名称与接入地址。先确认服务器相同协议、相同端口已有可用的 IPv6 监听。接入地址不决定服务器访问目标站点时的出站地址。

派生入口按配置顺序列在最前，其后是旧源和原生节点。两端保留「线路选择」手动组、私网直连及默认代理规则。Mihomo 文件的混合端口为 `7890`，桌面客户端可使用自己的端口设置；sing-box 文件使用 TUN。保留原有显示名称有助于客户端恢复上次选择。

## 发布：首次安装与迁移二选一

**新站点**：首次生成随机地址，之后自动复用。

```bash
sudo bash install.sh enable
```

**旧站点**：务必在本项目首次发布时使用 `--adopt-from`。传入旧 Web 根目录，不能传入它下面的随机目录。

```bash
sudo bash install.sh enable --adopt-from /path/to/old/www
```

旧根目录必须包含唯一的 43 位随机子目录，且其中有上述两份订阅。程序只继承目录名，不移动旧文件。已有地址不一致、来源不完整或验证失败都会停止发布。换机时如要保留地址，请通过私有通道迁移旧站点的 Web 根目录，不要提交到 Git。

两个命令都会先发布，再写入 `/etc/cron.d/convert-sub`。请确认 cron 服务正在运行。每五分钟重新检查输入，内容不变不切换版本；定时刷新发现当前版本缺失时会停止，不会擅自换链接。

### 接入 Web 服务

- **已有站点**：保留原域名、URL 路径、监听端口和 Tunnel，只把订阅站点的 Web 根目录指向 `/var/lib/convert-sub/current/www`。先校验 Caddy 配置，再重载。不要导入第二个相同端口的站点。
- **新建站点**：将 [Caddyfile.example](Caddyfile.example) 的站点块加入现有 Caddy 配置。示例仅监听 `127.0.0.1:18088`，上游 HTTPS 入口需另行配置。
- 两份完整 URL 保存在 `/var/lib/convert-sub/current/import-urls.txt`，只能由管理员读取。订阅链接相当于访问凭据，不要粘贴到工单、公共日志或在线转换服务。反代和 CDN 也应禁止缓存、避免记录完整访问路径。

迁移验收时，用原有客户端刷新，检查原节点名称、新增节点和两种配置的可用性。确认无误后再停用旧生成任务。若切换失败，将站点根目录指回旧位置即可。

## 日常操作与回滚

```bash
# 修改私有配置后立即更新，不等定时任务
sudo /usr/local/sbin/convert-sub --refresh

# 检查带时间的定时任务日志
sudo journalctl -t convert-sub -n 20

# 暂停本项目的定时任务，再切换回上一版
sudo bash install.sh pause
sudo /usr/local/sbin/convert-sub --rollback

# 修正源配置并检查后，再恢复发布和定时任务
sudo /usr/local/sbin/convert-sub --check
sudo bash install.sh enable
```

构建进程使用文件锁串行执行。新旧版本位于 `/var/lib/convert-sub/versions`，两份配置校验通过后才原子切换 `current` 指针。保留上一版用于回滚；首次发布没有上一版。回滚不会撤销源配置中的改动。

## 本地验证

在 Linux 下运行，测试使用临时目录、文档专用地址、随机测试参数和模拟的本机转换器，不读取生产配置。

```bash
python3 -m unittest -v test_convert_sub

# 指定真实校验器后，额外检查两种客户端的语法兼容性
TEST_SING_BOX=/usr/local/bin/sing-box TEST_MIHOMO=/usr/local/bin/mihomo \
  python3 -m unittest -v test_convert_sub
```

默认单元测试用测试替身模拟校验器的成功和失败。订阅分发、回源和真实节点连通性应在各自的运行环境验证。
