# DeepSeek Harness · Render Free

密码保护的 DSH Web UI。对外只开放代理监听的 `$PORT`，DSH 本身只监听 `127.0.0.1:3080`。

## Render 控制台

服务：`my-free-server-1`，新加坡，**Free / $0 month**，不绑卡。

| 设置 | 值 |
| --- | --- |
| Repository | `1230wsh-ctrl/my-free-server` |
| Branch | `main` |
| Language / Runtime | Node |
| Build Command | `npm install` |
| Start Command | `npm start` |
| Health Check Path | `/healthz` |

Environment 里由老大亲手填：

| Key | Value |
| --- | --- |
| `ACCESS_PASSWORD` | 自己定的密码，登录用户名固定 `admin` |
| `DEEPSEEK_API_KEY` | DeepSeek 密钥，仅留在 Render 服务端 |
| `PUBLIC_URL` | `https://my-free-server-1.onrender.com` |
| `NODE_VERSION` | `24.22.1` |
| `NODE_OPTIONS` | `--max-old-space-size=384` |

仓库中的 `render.yaml` 也声明了免费档、Node 版本和构建命令；两个 `sync: false` 项只在控制台填值，不会入库。

## 验证

1. 部署状态为 **Live**，日志无 OOM。
2. 手机浏览器打开 `https://my-free-server-1.onrender.com`。
3. 首次出现浏览器密码框：用户名 `admin`，密码为 `ACCESS_PASSWORD`。
4. 冷启动可能显示启动页并每 5 秒重试，之后进入 DeepSeek Harness。
5. 新部署首次可能需要一两分钟安装依赖；Render 免费服务闲置会休眠，冷启动较慢。

## 本机验证记录

使用独立回环端口与临时测试密码实测：

- 无密码、错误密码：HTTP `401`，且返回 `WWW-Authenticate`。
- 正确密码：返回 DSH HTML，标题 `DeepSeek Harness`。
- WebSocket 无密码、错误密码：`401`；正确密码：`101 Switching Protocols`。
- 原样保留 Host 和 Origin，否则 DSH `/api` 信任校验会返回 `403`。
- DSH 浏览器会话由代理在密码验证后自动建立，launch token 只留在服务端，不写日志或网页。
- DSH 子进程退出时，代理同步退出，交由 Render 重启。

## 注意

- 免费档为 512 MB 总内存；代码未预置任何密钥。遇到内存退出先看 Render Logs，再保留或调整 `NODE_OPTIONS`。
- DSH 有命令执行能力。不要把 `3080` 端口对外开放，不要删掉密码认证。
- 没有把原 `server.py` 带入新运行链路；其 `/health` 测试逻辑由代理 `/healthz` 取代。
- 当前部署工作目录：`/root/workspace/render-dsh`；远程分支已拉取，代码尚未提交或推送。
