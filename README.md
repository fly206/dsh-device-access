# @fly206/dsh-device-access

让 DSH 的 Agent 在 **用户审批 + 白名单约束** 下，从 bwrap 沙箱内临时访问宿主字符设备（串口 `/dev/ttyUSB*`、`/dev/ttyACM*`、USB、HID 等）。

> 兼容性：在 DSH `0.4.0-alpha.1`（Linux / bwrap）上验证。仅支持 Linux bwrap 后端；macOS Seatbelt、Windows 及 Landlock-only 环境不适用。

## 安装

在 DSH **插件 → 添加插件** 中填写 GitHub 仓库地址，或使用命令行：

```bash
dsh plugin --profile web add github:fly206/dsh-device-access
```

如果已发布到 npm：

```bash
dsh plugin --profile web add @fly206/dsh-device-access
```

## 使用
1. 让模型调用 `host_devices` 查看当前允许的候选设备。
2. 模型调用 `request_device_access` 时，界面会弹出审批卡，你选择只读/读写并允许。
3. 后续通过 `device_bash` 执行命令时，已批准设备会挂载进该命令的沙箱；普通 `bash` 不受影响。
4. 用 `revoke_device_access` 随时撤销。

## 配置（`cordis.patch.yml` 默认项）
- `allowedDevices`：允许申请的 glob 白名单（默认串口、USB、DRI、声卡、input、hidraw、i2c、spi、gpio 等）。
- `deniedDevices`：黑名单，优先级高于白名单；块设备与 `/dev/mem` 等始终拒绝。
- `allowWriteAccess`（默认 `true`）、`maxDevicesPerSession`（默认 `8`）、`commandTimeoutMs`（默认 `60000`）。

## 权限与风险披露
- 批准后的命令可以直接操作对应硬件设备（如写串口、控制 USB 外设）。
- 插件不访问网络，不收集或上传任何数据；设备授权仅存于内存，重启或会话销毁后失效。

## 本地测试

```bash
DSH_INSTALL_DIR=/usr/lib/node_modules/@deepseek-ai/dsh node --test test/
```

## License
MIT

[![](https://img.shields.io/badge/powered_by-dsh-4D6BFE?style=flat-square&logo=deepseek&logoColor=white)](https://github.com/deepseek-ai/deepseek-harness)
