# DTB 槽位派生与核验服务（v17 Flat Device Tree）

机箱按槽位派生 v17 `.dtb` 时，坏包、块越界/重叠、令牌错配、字符串未闭合、断尾以及
总线启停导致的地址冲突都会让下游拿到非法或冲突的设备树。本项目提供一个**零第三方依赖**
（仅 Python 3.11 标准库）的设备树核验与槽位派生 HTTP 服务，并可用 **Docker Compose** 一键启动。

- 内置 7 个确定性 DTB 样本：1 个丰富合法底座（另附 1 个最小合法样本）+ 5 类坏样本。
- 另内置 **8 个确定性 FIT `.itb` 样本**：完整合法包（gzip kernel + 未压缩 fdt + 可选 ramdisk，
  全量 sha256）与最小合法包，外加坏魔数、越界重叠、摘要不符、解压超 64MiB 上限、坏 gzip、断尾 6 类坏包。
- 校验头部与三个块（memory reservation / structure / strings）的对齐、越界、重叠；
  节点闭合；同级节点名唯一；属性名唯一；`phandle` 合法（u32 非 0）且全局唯一。
- FIT `.itb` 核验：外部区起于 `align4(totalsize)`；`/images` 下 kernel、未压缩 fdt 与可选 ramdisk
  的 `data-offset` 4 字节对齐、`data-size` 正长且区间不重叠/不越界；`compression` 仅 `none`/`gzip`
  （gzip 流式计数、解压 ≤64MiB，不缓冲解压量）；`load` 为 1/2 单元；`hash@*` 的 sha256 对**存储载荷**逐一核验。
- `.itb` 可入库、绑定到槽位、解绑与导出合成：绑定时 fdt 取**本槽派生 .dtb 长**、gzip 取**解压长**、
  none 取原长计算无溢出装载区间，区间须互不重叠、落入启用 `/memory` 并避开其余启用 reg 与保留区；
  绑定后该槽后续订单**同步重验**，冲突整单拒收、现态不变。
- 导出 `.itb` 时把 fdt 换成本槽 `.dtb`，重算 `data-size`/`data-offset` 与 fdt 的 sha256，
  重排外部区；kernel/ramdisk 原载荷逐字节保留，合成包立即重解析、重验通过才返回；
  哈希用 `memoryview` 零拷贝、gzip 分块计数，工作集不随载荷或解压量增长。
- 所有诊断都带**绝对字节偏移 `offset` 与原因 `reason`**；校验/订单/绑定失败时**原状态不变**，
  服务进程继续运行。
- 按父节点 `#address-cells/#size-cells`（1 或 2 单元，缺省按 libfdt 约定为 1/1）
  解码子节点 `reg` 的正长、无溢出区间；节点自身与任一祖先 `status` 恰为 `disabled` 时停用。
- 槽位绑定底座后，可在**单个原子订单**内增/改属性、改 `status`、登记带名
  `shared`/`exclusive` 保留区；任一规则冲突则**整单拒收**。
- 跨槽仲裁：同名共享区跨槽必须完全一致（同区间同模式）；异名或含独占的区域跨槽不得重叠；
  槽内保留区必须落在启用的 `/memory` reg 内，且不得与其余启用节点 reg 重叠。
- 解绑即释放；在用底座禁止删除（409）。
- 导出合法 v17 `.dtb`：未改项**原序原字节**保留（token 跨度直接拷贝），改项就地重编码、
  新属性名追加到 strings 块；无改动槽位直接回传底座原始字节；导出物重建底座后逻辑一致、
  可再次导出且字节稳定。工作集只持有底座原始字节与槽位的少量变更描述，
  不会按属性值大小为每个槽位复制整棵树。

## 快速开始

### Docker Compose（推荐）

```bash
docker compose up --build
# 服务监听 http://localhost:8000
curl -s http://localhost:8000/healthz
# {"status":"ok","service":"dtb-slot-derive","version":"1.0.0"}
```

- 主机端口可用 `PORT=8080 docker compose up --build` 改映射（容器内始终监听 8000）。
- 浏览器打开 `http://localhost:8000/ui` 得到可视化核验/派生控制台；`/` 是自描述 API 目录，
  `/openapi.json` 是 OpenAPI 描述。
- 内置冒烟脚本（容器起来后在宿主机运行）：`python3 scripts/smoke.py http://localhost:8000`。

### 本地直接运行（无需安装依赖）

```bash
python3 -m dtbsvc.cli serve --host 0.0.0.0 --port 8000
# 或：PORT=8000 DTB_MAX_BODY_MB=128 python3 -m dtbsvc.cli serve
```

其他 CLI：

```bash
python3 -m dtbsvc.cli samples --json          # 列出内置样本
python3 -m dtbsvc.cli check-samples           # 对全部样本跑核验（CI 用，退出码非 0 即失败）
python3 -m dtbsvc.cli validate path/to/x.dtb  # 命令行核验单个文件（坏文件退出码 2）
python3 -m dtbsvc.cli export-samples ./samples # 把内置样本写成 .dtb 文件
```

### 测试

```bash
python3 -m unittest discover -s tests -v   # 60 个用例：DTB 编解码/偏移/地址语义/导出保持/全 API 冲突矩阵 + ITB 样本/仲裁/合成
# 或只跑原 DTB 套件：python3 -m unittest tests.test_all -v   # 34 个用例
# ITB 专项：     python3 -m unittest tests.test_itb -v       # 26 个用例
```

CLI 还支持 ITB：

```bash
python3 -m dtbsvc.cli itb-samples --json              # 列出内置 ITB 样本（含别名）
python3 -m dtbsvc.cli check-samples                   # DTB + ITB 全部样本 CI 核验
python3 -m dtbsvc.cli itb-validate path/to/x.itb      # 命令行核验 FIT 包（坏包退出码 2）
python3 -m dtbsvc.cli export-itb-samples ./itb-samples # 把内置 ITB 样本写成 .itb 文件
```

## API 约定

- 规范前缀 `/api/v1`；同时支持不带前缀的等价路由（如 `/bases`）与 `/api/...`。
- 请求/响应默认 JSON；`.dtb` 下载端点返回 `application/octet-stream`。
- 错误统一形状：

```json
{ "ok": false,
  "error": { "code": "order_rejected", "message": "order rejected as a whole; slot state is unchanged" },
  "errors": [ { "code": "shared_region_inconsistent", "offset": 1234, "reason": "...", "details": { } } ] }
```

HTTP 状态：`200/201` 成功；`400` 请求格式错误；`404` 资源不存在；`409` 底座在用（`base_in_use`）、
ITB 在用（`itb_in_use`）或槽位已绑其它 ITB（`slot_itb_already_bound`）；`413` 体过大；
`422` DTB/ITB 核验失败或订单/绑定冲突（`errors` 给出全部已收集问题，每条含 `code`、`reason`，
布局类错误带绝对 `offset`）。

### 1. 内置样本

| sample_id | 类别 | 预期主要诊断码 |
|---|---|---|
| `valid-v17` | 合法丰富机箱底座（2/1 单元 reg、status 链、7 个唯一 phandle、mem-rsv） | 无 |
| `valid-minimal` | 最小合法 v17 | 无 |
| `bad-magic` | 坏魔数（offset 0 被改成 `0x12345678`） | `bad_magic` @0 |
| `bad-block-overlap` | strings 块落入 structure 块且越界 | `block_overlap`、`block_out_of_bounds` |
| `bad-token` | 结构流出现非法令牌 `0x00000007` | `invalid_token` @64、`node_not_closed` |
| `bad-string-unterminated` | strings 块属性名无 NUL | `string_unterminated` @88 |
| `bad-truncated-tail` | 结构块中途断尾（总长仍在头里） | `blob_truncated` @82、`truncated_token` @80、`node_not_closed` |

```bash
curl -s http://localhost:8000/api/v1/samples | python3 -m json.tool
curl -s http://localhost:8000/api/v1/samples/bad-magic/report | python3 -m json.tool
curl -OJ http://localhost:8000/api/v1/samples/valid-v17/dtb
```

### 2. 无状态核验（不建底座）

三种入参：原始字节、multipart 文件、JSON（`sample_id` / `data_b64` / `data_hex` / `data[]`）。

```bash
curl -s -X POST http://localhost:8000/api/v1/validate \
  --data-binary @bad-magic.dtb -H 'Content-Type: application/octet-stream' | python3 -m json.tool

curl -s -X POST http://localhost:8000/api/v1/validate -H 'Content-Type: application/json' \
  -d '{"sample_id":"bad-token"}'
```

### 3. 建底座 / 管理底座

```bash
# 选样本建底座
curl -s -X POST http://localhost:8000/api/v1/bases -H 'Content-Type: application/json' \
  -d '{"sample_id":"valid-v17","name":"chassis-main"}'

# 上传文件建底座（multipart）
curl -s -X POST http://localhost:8000/api/v1/bases -F 'file=@my.dtb' -F 'name=my-base'

# 原始字节上传
curl -s -X POST 'http://localhost:8000/api/v1/bases?name=my-base' \
  --data-binary @my.dtb -H 'Content-Type: application/octet-stream'

curl -s http://localhost:8000/api/v1/bases            # 列表（含 slot_count/in_use）
curl -s http://localhost:8000/api/v1/bases/<base_id>  # 详情：header/三块/树/地址图/phandle
curl -OJ http://localhost:8000/api/v1/bases/<base_id>/dtb
curl -X DELETE http://localhost:8000/api/v1/bases/<base_id>   # 在用 -> 409 base_in_use
```

`POST /bases` 只有在完整核验通过后才落库；坏样本返回 422 且不会产生底座。

### 4. 绑定槽位与原子订单

```bash
curl -s -X POST http://localhost:8000/api/v1/bases/<base_id>/slots \
  -H 'Content-Type: application/json' -d '{"slot_id":"slot-0"}'
```

订单端点：`POST /api/v1/slots/<slot_id>/orders`（提交）与 `/dry-run`（只预检不提交）。
`operations` 支持：

- `set_property`：`{op, node:"/绝对路径", name:"属性名", value:<值描述符>}`（存在即改、不存在即增）。
- `set_status`：`{op:"set_status", node, status:"okay|disabled|..."}`。
- `remove_property`：删除底座原有属性（导出时跳过其原始 token 跨度）或本槽新增属性。
- `put_reservation`：`{op, name, mode:"shared|exclusive", start, size}`（也可用 `end` 代替 `size`；
  整数支持十进制或 `0x` 十六进制字符串）。
- `remove_reservation`、`reset`（清空本槽全部变更与保留区）。

值描述符：字符串直接给 JSON 字符串（按 DT 约定补 NUL）；整数列表为 u32 单元；
也支持 `{"type":"u32","values":[...]}`、`{"type":"u64",...}`、
`{"type":"string","value":"..."}`、`{"type":"strings","values":[...]}`、
`{"type":"bytes","hex":"..."}` 或 `{"base64":"..."}`。

完整示例：

```bash
curl -s -X POST http://localhost:8000/api/v1/slots/slot-0/orders \
  -H 'Content-Type: application/json' -d '{
  "operations": [
    {"op":"set_status","node":"/soc@10000000/i2c@10030000","status":"disabled"},
    {"op":"set_property","node":"/","name":"chassis-policy",
     "value":{"type":"string","value":"dual-slot"}},
    {"op":"put_reservation","name":"dma-pool","mode":"shared",
     "start": 3523215360, "size": 16777216}
  ]}'
# 0x82000000 = 3523215360 ; 0x01000000 = 16777216
```

冲突判定（在候选状态上一次性收集全部错误，任一错误即 422 且不提交）：

| 规则 | 错误码 |
|---|---|
| 保留区区间非法（size≤0、u64 回绕等） | `reservation_non_positive` / `reservation_overflow` |
| 父单元宽度不是 1/2 或 reg 长度/项非法 | `unsupported_cell_width` / `malformed_reg` / `reg_zero_length` / `reg_overflow` |
| 无启用 `/memory` 或保留区不在其 reg 并集内 | `no_enabled_memory` / `reservation_outside_memory` |
| 与其他启用节点 reg 重叠 | `reservation_overlaps_node_reg`（带节点路径与 reg 偏移） |
| 同槽异名区重叠 | `slot_reservation_overlap` |
| 同名共享跨槽区间不一致 | `shared_region_inconsistent` |
| 异名跨槽重叠 | `different_named_region_overlap` |
| 独占区与任何跨槽区域重叠（含同名/模式不一致） | `exclusive_region_overlap` |

查看与导出：

```bash
curl -s http://localhost:8000/api/v1/slots/slot-0                 # 变更/保留区/有效地址图
curl -s http://localhost:8000/api/v1/bases/<base_id>/reservations # 全槽保留区与冲突视图
curl -OJ http://localhost:8000/api/v1/slots/slot-0/dtb           # 导出派生 .dtb
curl -s http://localhost:8000/api/v1/slots/slot-0/export | python3 -m json.tool  # base64 + sha256
curl -X DELETE http://localhost:8000/api/v1/slots/slot-0         # 解绑释放
```

### 5. 外部 FIT 包（.itb）入库、槽位绑定与合成导出

`.itb` 是一棵 v17 FDT（FIT 树，含 `/images`）加**外部载荷区**。本服务约定外部区起于
`align4(FIT 头 totalsize)`；每个镜像用 `data-offset`（相对外部区起点，4 字节对齐）+ 正长
`data-size` 定位尾载荷。路由统一前缀 `/api/v1`，同时支持 `/itb`、`/fit` 等单数/别名前缀。

内置 ITB 样本（`GET /api/v1/itbs/samples`，ID 支持别名，如 `fit-bad-hash` → `itb-bad-hash`）：

| sample_id | 类别 | 预期主要诊断码 |
|---|---|---|
| `itb-valid` | 合法完整包：gzip kernel(解压 5376B) + 未压缩 `valid-minimal` fdt + raw ramdisk，三镜像 sha256 全过 | 无 |
| `itb-valid-minimal` | 合法最小包：none kernel + fdt，无 ramdisk | 无 |
| `itb-bad-magic` | FIT 容器魔数 offset 0 被改 | `bad_magic` @0 |
| `itb-bad-range-overlap` | 补丁 data-offset/size 致 fdt 压 kernel、ramdisk 越 EOF | `itb_region_overlap`（交集偏移）、`itb_data_out_of_bounds` |
| `itb-bad-hash` | ramdisk 载荷翻 1 字节、摘要未更新 | `itb_hash_mismatch`（偏移指向 hash `value`） |
| `itb-bad-compression` | gzip 是 64MiB+4KiB 零的紧凑流（文件仅 ~65KiB） | `itb_compression_too_large` |
| `itb-bad-gzip` | gzip 头合法但 deflate 流损坏 | `itb_bad_gzip`（偏移指向载荷起点） |
| `itb-bad-truncated` | 截掉文件尾 48 字节，末载荷断尾 | `itb_payload_truncated`（offset=文件尾，details.missing） |

无状态核验与入库（三种入参同 DTB）：

```bash
curl -s -X POST http://localhost:8000/api/v1/itbs/validate \
  --data-binary @boot.itb -H 'Content-Type: application/octet-stream' | python3 -m json.tool
curl -s -X POST http://localhost:8000/api/v1/itbs/validate -H 'Content-Type: application/json' \
  -d '{"itb_sample_id":"itb-bad-hash"}'
curl -s -X POST http://localhost:8000/api/v1/itbs \
  -H 'Content-Type: application/json' -d '{"itb_sample_id":"itb-valid","name":"chassis-netboot"}'
# multipart / 原始字节 / data_b64|data_hex 同样支持；坏包返回 422 itb_validation_failed 且不落库
curl -s http://localhost:8000/api/v1/itbs                      # 列表（含 binding_count/in_use/bound_slots）
curl -s http://localhost:8000/api/v1/itbs/<itb_id>             # 详情：外部布局/压缩/load/hash 逐项结果
curl -OJ http://localhost:8000/api/v1/itbs/<itb_id>/itb        # 下载入库原始字节
curl -X DELETE http://localhost:8000/api/v1/itbs/<itb_id>    # 在用 -> 409 itb_in_use（带 slot_ids）
```

绑定到槽位（两种等价写法）。绑定在候选状态上完成全部装载仲裁，任一错误返回 422
`itb_binding_rejected` 且**不创建绑定**：

```bash
curl -s -X POST http://localhost:8000/api/v1/itbs/<itb_id>/bindings \
  -H 'Content-Type: application/json' -d '{"slot_id":"slot-0"}'
curl -s -X POST http://localhost:8000/api/v1/slots/slot-0/itb \
  -H 'Content-Type: application/json' -d '{"itb_id":"<itb_id>"}'
curl -s http://localhost:8000/api/v1/slots/slot-0/itb-binding  # 装载区间仲裁视图
curl -s http://localhost:8000/api/v1/itbs/<itb_id>/bindings    # 该包的全部绑定
```

仲裁规则（区间均为半开 `[load, load+effective_size)`，偏移/原因齐全）：

1. 有效长度：`fdt` = **本槽当前派生 .dtb 字节数**（不是包内占位 fdt 长度）；
   `compression=gzip` 的 kernel/ramdisk = 流式解压计数（入库时一次算好，分块、上限 64MiB）；
   `none` = `data-size` 原长。
2. `load` 1 单元按 u32、2 单元按 u64 解码；`load+len` 超出寻址宽度 → `itb_load_overflow`。
3. 三个镜像（及任何带 load 的镜像）区间**两两不重叠** → `itb_image_load_overlap`。
4. 每个区间必须包含在槽位派生树启用的 `/memory` reg 并集内，否则 `itb_load_outside_memory`
   （无启用 memory 时 `itb_load_no_memory`）。
5. 不得与其余**启用节点 reg** 重叠 → `itb_load_overlaps_node_reg`（带节点路径与 reg 偏移）。
6. 不得与保留区重叠：覆盖本槽候选保留区（订单未提交也按候选重验）及同底座其余槽已提交保留区
   → `itb_load_overlaps_reservation`（带 owner slot 与区间）。

**后续订单同步重验**：对已绑定 ITB 的槽提交订单时，订单先在候选副本上渲染派生 DTB，
并用候选 fdt 长度/候选保留区重跑上述全部 ITB 规则；任何冲突与 DTB/保留区/跨槽错误一起整单拒收，
槽位变更、保留区与 ITB 绑定均保持现状（dry-run 同样预检但不提交）。

解绑与释放：

```bash
curl -X DELETE http://localhost:8000/api/v1/slots/slot-0/itb          # 仅解绑 ITB，槽位保留
curl -X DELETE http://localhost:8000/api/v1/itbs/<itb_id>/bindings/slot-0
curl -X DELETE http://localhost:8000/api/v1/slots/slot-0              # 删槽一并释放 ITB 绑定
# 仍有绑定的 ITB 删除 -> 409 itb_in_use；全部解绑后 DELETE /itbs/<id> -> 200
```

合成导出（核心）：

```bash
curl -OJ http://localhost:8000/api/v1/slots/slot-0/itb               # 合成 .itb 二进制
curl -s http://localhost:8000/api/v1/slots/slot-0/itb/export \
  | python3 -c "import sys,json;r=json.load(sys.stdin);print(r['verified'],r['size'],r['sha256'])"
```

导出器以入库原包为基础：用字节保持重写器更新 fdt 节点的 `data-size`、重排后各镜像的
`data-offset`（按原偏移顺序 4 字节对齐重排外部区，属性值保持原编码宽度）以及 fdt 各
`hash@*` 的 sha256 `value`；fdt 载荷换成本槽派生 `.dtb`；kernel/ramdisk 原始载荷与 FIT 树中
所有未改 token 跨度原样保留。合成结果立即 `parse_itb` 全量重验（容器三块、对齐、重叠、
压缩、全部 sha256），`/itb/export` 返回 `verified:true` 与 `data_b64`；字节确定、可重复导出。
下载响应带 `X-ITB-Sha256`。内存策略：ITB 原字节只存一份；哈希走 `memoryview` 零拷贝切片，
gzip 按 64KiB 压缩块 + 1MiB 输出上限分块计数，超大载荷（测试用 4MiB ramdisk）不会让服务内存
随载荷或解压量线性增长。

## 内置样本底座的地址布局（用于手工验证）

`valid-v17`（根 `#address-cells=<2> #size-cells=<2>`）：

- `/memory@80000000`：`reg = <0x0 0x80000000 0x0 0x40000000>` → 启用区间 `[0x80000000, 0xc0000000)`（1 GiB）。
- `/firmware@80000000`：`[0x80000000, 0x80200000)`，启用——保留区若压到该区域会被拒。
- `/cpus` 为 1 地址单元、0 大小单元；`cpu@0` okay（phandle 1），`cpu@1` **disabled**（phandle 2，不产生区间）。
- `/soc@10000000`（1/1 单元）下：`uart@10000000 [0x10000000,0x10001000)` okay、
  `ethernet@10010000 [0x10010000,0x10012000)` okay、`spi@10020000` **disabled**、
  `i2c@10030000 [0x10030000,0x10031000)` okay、`intc@10040000` phandle `0x20`（uart 的
  `interrupt-parent` 指向它，引用完整）。
- `/slot-bays`（1/1）：`slot@0 [0,0x10000)`、`slot@1 [0x10000,0x20000)`，均 okay。
- mem-rsv 块含一条 `(0x80000000, 0x200000)` 条目加 `(0,0)` 终止符。

推荐的正向保留区示例：`dma-pool` shared `start=0x82000000 size=0x01000000`
（位于空闲 RAM，避开 firmware）；第二个槽以**相同名称相同区间**加入即一致放行。

## 实现要点

```
dtbsvc/
  dtbformat.py  FDT 常量/大端编解码、值描述符、声明式 Builder、块装配、字节保持重写导出器
  dtbparse.py   韧性解析器 + 头/三块校验 + 闭合/命名/phandle 校验 + reg 地址图与启用判定
  fit.py        FIT .itb 解析/核验：外部区布局、data-offset/size、gzip 分块计数与 64MiB 上限、
                1/2 单元 load、hash@* sha256 核验、fdt 替换/偏移重排/摘要更新的合成与重验
  samples.py    7 个确定性内置 DTB 样本（含 5 类坏包，偏移固定可复现）
  itbsamples.py 8 个确定性内置 ITB 样本（合法 ×2 + 6 类坏包，含紧凑构造的超 64MiB gzip）
  engine.py     内存 Store、底座/槽位/ITB 生命周期、候选态原子订单、跨槽冲突仲裁、ITB 装载仲裁
  api.py        stdlib ThreadingHTTPServer 路由、JSON/原始字节/multipart、错误契约、/ui 控制台
  cli.py        serve / validate / samples / export-samples / check-samples / itb-validate /
                itb-samples / export-itb-samples
  web/index.html 无外部依赖的单页核验控制台（含 ITB 入库/绑定/导出卡片）
tests/test_all.py  34 个 unittest（含真实 HTTP 服务器与完整冲突矩阵）
tests/test_itb.py  26 个 ITB 专项 unittest（样本码/偏移、仲裁矩阵、原子重验、合成保持、HTTP 全流程与别名）
scripts/smoke.py   对运行中服务的端到端冒烟（DTB + ITB 全链路）
Dockerfile / docker-compose.yml / .dockerignore / requirements.txt
```

- **偏移可复现**：坏样本由字节级构造，例如 `bad-token` 的非法令牌固定在结构块偏移 8
  （文件偏移 64），`bad-string-unterminated` 的未闭合名字固定在 strings 块起点（文件偏移 88）。
- **原子性**：订单先在候选 `changes/reservations` 副本上完成编码、渲染、重解析与全部规则校验；
  只有零错误才替换槽位状态。失败请求不触碰 Store，也不保留候选对象。
- **字节保持**：导出器按原始 token 流逐项遍历；未改的 `FDT_BEGIN_NODE` 名字域、`FDT_PROP`
  完整跨度（token+len+nameoff+value+padding）、`FDT_END_NODE/FDT_END/NOP` 均从原 blob 切片复制；
  改名不需要（属性名是键的一部分），新名字追加到原 strings 块之后，因此旧 `nameoff` 全部不变。
- **内存策略**：底座字节只存一份；槽位只存变更值（通常很小）；大属性的值在 API 描述中
  单元数组按 64 项截断（`hex` 仍为完整载荷）；导出用单个 `bytearray` 顺序装配，
  测试 `test_large_property_does_not_break_export_and_preserves_bytes` 用 4 MiB 属性验证。
- 服务为多线程 HTTP（`ThreadingHTTPServer`，daemon 线程），状态变更由可重入锁串行化；
  单个请求内的解析异常被捕获并返回 500 JSON，不会终止进程。

## 配置

| 环境变量 | 默认 | 说明 |
|---|---|---|
| `PORT` | `8000` | 容器内/`cli serve` 监听端口（compose 映射 `"${PORT:-8000}:8000"`，注意宿主变量与容器内环境分别插值） |
| `HOST` | `0.0.0.0` | 监听地址 |
| `DTB_MAX_BODY_MB` | `128` | 上传请求体上限，超限返回 413 |

状态保存在进程内存中，重启即清空；内置样本与全部校验逻辑不依赖磁盘或外部服务。
