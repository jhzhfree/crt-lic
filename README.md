# crt-lic 离线授权工具

签发端用加密的 Ed25519 私钥签发硬件绑定授权。接入端只需要可信公钥和授权文件。授权内容是带签名的明文 JSON，包含授权用户（客户或组织）、用户上限、资源上限、功能列表、产品、硬件特征码、授权编号和 UTC 签发及到期时间。不要在文件中填写密码等秘密。

## 安装

Python 3.10 及以上。签发端和接入端都可用以下命令安装。Ubuntu 24.04 如缺少 venv，请先安装 python3-venv。

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
crt-lic --help
```

## 从获取特征码到签发

1. 在**目标服务器**的 Cockpit 中打开“工具 → 软件授权”，复制或下载硬件特征码。也可在目标机器执行 `crt-lic fingerprint`。它必须和最终验证进程读取到的标识一致。
2. 在离线签发端创建密钥对。首次操作一次即可。命令拒绝覆盖已有文件。保存私钥及口令的独立安全备份，勿将私钥、口令上传到服务器、Git 或聊天。

```sh
mkdir -m 700 "$HOME/issuer"
cd "$HOME/issuer"
crt-lic keygen --private issuer.pem --public public.pem
```

3. 将客户提供的 `hardware-code.txt` 放入当前目录。按实际情况替换示例参数。每个功能使用一个 `--feature`，标识以小写字母开头，可以包含数字、点、下划线和连字符。用户和资源上限均为正整数。到期时间必须包含时区，到达该时刻立即失效。

```sh
crt-lic issue --private issuer.pem --out customer.lic \
  --licensee "示例企业" --users 50 --resources 200 \
  --hardware "$(cat hardware-code.txt)" \
  --expires 2030-12-31T23:59:59+08:00 \
  --product system-platform --feature reports --feature inventory
crt-lic verify --public public.pem --license customer.lic \
  --hardware "$(cat hardware-code.txt)"
```

签发端的 `verify --hardware` 仅用于复核给定目标，无法证明远端机器确实持有该硬件。运行时使用 `check` 或 SDK 的 `authorize` 自动读取本机。密钥生成及签发默认交互输入口令，自动化操作可提供 `--password-file`，权限建议 0600，口令长度 12–1023 字节。

## 在接入软件中验证

先通过可信部署渠道将 `public.pem` 放到管理员控制的路径。切勿从客户端提交的授权文件中选择公钥。授权文件可由 Cockpit 在目标机器验证并安装为 `/etc/cockpit/crt-lic/license.lic`，或由接入软件使用自己的文件路径。针对其它产品请在签发、验签和检查时一致指定自定义 `--product`。Cockpit 默认产品为 `system-platform`。

```sh
crt-lic verify --public public.pem --license customer.lic
crt-lic check --public public.pem --license customer.lic \
  --product system-platform --feature reports --users 50 --resources 200
```

任意语言可使用子进程以参数数组调用 `check`。正常返回 0 且标准输出 JSON 中 `valid` 为 true 才可放行。授权拒绝返回 1，参数、文件、密钥或运行环境错误也会返回非零。不要仅凭解析出的字段放行。

Python 示例（在业务服务端调用）：

```python
from pathlib import Path
from crt_lic import LicenseError, authorize

def can_export(customer, total_users, total_resources):
    directory = Path("/etc/cockpit/crt-lic")
    try:
        with (directory / "license.lic").open("rb") as stream:
            document = stream.read(65537)
        claims = authorize(document, (directory / "public.pem").read_bytes(),
                           product="system-platform", feature="reports",
                           users=total_users, resources=total_resources)
    except (LicenseError, OSError):
        return False
    return claims["licensee"] == customer
```

- 用量由业务后端统计，传入**本次操作完成后的总数**，包括本次新增数量，不能信任浏览器提供的用量。等于上限允许，超过任意上限拒绝。并发创建时在同一事务中统计、校验并写入。若有多租户，应将验签返回的授权用户与本地客户记录做匹配。
- `verify_license(document, public_key, product=...)` 校验完整性、产品、硬件、有效期。功能和额度检查使用 `authorize`，不会自动限制任何现有软件功能。
- 常见错误包括 `bad_signature`、`wrong_product`、`wrong_hardware`、`not_yet_valid`、`expired`、`feature_disabled`、`users_exceeded` 和 `resources_exceeded`。不要缓存永久放行结果。
- 虚拟机克隆、固件标识重复、系统时间被修改、客户拥有主机管理权限等均会影响离线授权的可靠性。此方案不提供在线吊销、可信时钟或跨主机共享用量。

## HW2 硬件绑定与升级

新签发至少需要两类标识。每类单独计算 SHA-256 摘要，整组摘要随授权一起签名。U 为产品 UUID（40），B 为主板序列号或设备树序列号（25），D 为非移动磁盘序列号（20），N 为永久网卡 MAC（15）。多盘或多网卡按各类可读标识的字典序取最小值，新增设备也可能改变选中项。

验证时至少两类与签发时相同，且匹配权重达到签发总权重的 70%。不可读项计失配，新增类别不加分，验证不会更新签发基准。四类齐全时单独更换磁盘仍有 80 分，同时换盘和网卡只剩 65 分。仅两类时两者都必须匹配。出现误判请先检查服务权限和容器可见设备，仍不达标时重新采集签发。

先升级 Cockpit 和业务验证端，再签发 HW2。原 HW1 授权继续按 UUID、主板或设备树、网卡的原优先级精确验证，不享受容错。升级授权请重新采集 HW2。

## 测试

```sh
python -m unittest discover -s tests -v
```

Cockpit 的 `pkg/licensing/runtime.py` 与此仓库的 `crt_lic/runtime.py` 保持相同。同步时只复制验证模块，不复制任何签发密钥。
