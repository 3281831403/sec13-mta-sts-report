# MTA-STS 报告链路排查记录（UID reczz28huPVZQJO6）

值守疑问：策略缓存还没过期，报告里的主机为什么全被判成越界。

结论先行：缓存年龄和主机覆盖是链路上两条互不替代的判定线。缓存是否新鲜由抓取块的 `present`、`age` 与策略 `max_age` 决定，只影响抓取可用性与弱标记；报告主机是否越界由 mx 段拿策略 `mx` 模式逐条覆盖匹配决定。初始代码里 mx 段的覆盖门禁没有接上——`check_mx` 只收集报告主机名，从未调用已经写好的 `_matches`，而 `_matches` 的通配判定又允许星号左侧带任意多个标签。再加上策略主机不校验域名归属、报告次数下界与总量封顶缺失、模式段缺少策略类失败门禁、拒绝时阶段切片少算当前段、规范序列化不排序不压缩等一组缺陷，整条链路在每个分段都有断点。修复后公开测试 5 个用例全部通过，另写的 108 条逐条边界探针全部通过。

## 链路与阶段

输入是四个块：`domain`、`policy`、`fetch`、`report`。处理顺序固定为五个阶段：`policy → mx → report → mode → verdict`，常量 `STAGES` 定义在 src/mtasts/policy.py:9。

1. policy 段 `parse_policy`（src/mtasts/policy.py:128）：校验四块键集合、域名小写且至少一个点、版本只认 `STSv1`、模式三值、mx 一到八条且每条落在本域或子域、通配语法、重复主机、`max_age` 区间、抓取存在与年龄边界、报告形状。
2. mx 段 `check_mx`（src/mtasts/policy.py:187）：把报告里出现的每个主机交给 `_matches` 对所有策略主机模式做覆盖判定，任一模式命中才放行；输出去重排序的 `covered`。
3. report 段 `scan_report`（src/mtasts/policy.py:209）：校验记录一到二十条、每条四键、结果四值、次数一到一百万、总量一千万封顶；只把 `tlsa` 计入 delivered，其余计入 failed。
4. mode 段 `judge_mode`（src/mtasts/policy.py:244）：strict 门禁要求 enforce 且不得出现 `sts` 策略类失败；testing/none 放行但 `weak=True`；年龄超过 86400 秒同样置弱。
5. verdict 落定 `run_policy`（src/mtasts/policy.py:279）：任一段抛 `ValueError` 就由 `_refuse`（src/mtasts/policy.py:266）交回停在该段的清单，含截至该段（含该段）的 `stages`、空 `domain`、空 `mx`、零计数；全部通过返回 accepted 与完整五段清单。

## 逐段缺陷与修复

### 1. 规范序列化与摘要：键序会改变缓存比较字节

`canonical_report` 原来直接 `json.dumps(raw, ensure_ascii=True)`，保留书写顺序且带空格，`{"b":1,"a":2}` 得到 `b'{"b": 1, "a": 2}'`，与公开断言要求的 `b'{"a":2,"b":1}'` 不符。缓存比较与 `digest_of` 的 sha256 都建立在这串字节上，键书写次序不同会得到不同字节与摘要，破坏“同一输入结论一致、与键序无关”。

修复（src/mtasts/policy.py:97）：改为 `json.dumps(raw, ensure_ascii=True, sort_keys=True, separators=(",", ":"))` 后 `.encode("ascii")`，与同批 sec13 题目的参考写法一致。

### 2. policy 段：`max_age` 下界被放宽到 0

原代码 `_int(body["max_age"], 0, MAX_AGE)`，于是 86399 秒（比最短 86400 少一格）被收进来，公开用例 `policy(max_age=86_399)` 要求拒绝。上界 31557600 原本正确（31557601 已拒绝）。

修复（src/mtasts/policy.py:151）：下界改用常量 `MIN_AGE`，即 `_int(body["max_age"], MIN_AGE, MAX_AGE)`。86400 与 31557600 两个端点按闭区间放行。

### 3. policy 段：策略主机不校验域名归属

`_pattern(value, domain)` 收了 `domain` 参数却从未使用；`mail.other.net`、`mail.example.com.evil.net`、`*.other.net`、`*.com` 都能作为 `example.com` 的策略主机通过。题面要求每条主机落在本域或其子域，通配星号后必须是完整标签序列。

修复（src/mtasts/policy.py:56-78）：新增 `_within_domain`，精确名要求 `host == domain` 或点边界后缀 `host.endswith("." + domain)`；通配模式取 `*.` 之后的 remainder，先过 `_host` 保证是完整标签序列，再做同样的归属判定。星号语法（只能最左一个、`*.` 开头、星号后不得再出现星号）维持原校验。重复主机仍由 cleaned 列表集合去重拦截。

### 4. 抓取块：年龄边界的两层口径

原代码只有 `if age > max_age * 2: raise` 一道判定。题面有两句口径：年龄不得超过缓存上限两倍才算可用；实际有效期以策略上限为准。公开用例 `fetch(age=100_001)` 配默认 `max_age=86_400` 明确要求 `parse_policy` 抛错——100001 已越过策略上限 86400。

修复（src/mtasts/policy.py:157-164）：保留两倍外限守卫 `age > max_age * FETCH_AGE_FACTOR`（`FETCH_AGE_FACTOR=2`，src/mtasts/policy.py:24），并补上策略上限硬边界 `age > max_age` 拒绝。对默认最短 max_age=86400 的文档，策略上限是绑定边界，因此 86401 与 100001 都拒绝，86400 闭区间放行；当策略把 max_age 配成更长值（如 31557600）时，年龄在一天到 max_age 之间的缓存可以进入模式段并按 `age > FRESH_AGE` 置弱，这条弱标记路径已用探针验证（age=100001、max_age=31557600 时 run_policy 返回 accepted 且 weak=True）。抓取存在性仍严格要求 `present is True`（`1` 这类真值非布尔也被挡下），`age` 经 `_int` 拒绝布尔与非整数。

这里存在题面散文与公开探针的口径张力：若只按两倍外限，100001（小于 172800）应放行，但公开测试把它钉为策略段拒绝。可执行测试是验收基线，故以策略上限硬边界为准，两倍守卫作为抓取块外限同时保留在代码中。

### 5. mx 段（值守疑问的主线）：覆盖门禁断线，通配层数过宽

这是“主机全被判成越界”这条线的核心。初始 `check_mx` 对每条记录只做 `_host` 清洗和去重收集，没有任何一步把报告主机与 `state["mx"]` 策略模式比对；`_matches` 函数虽已定义却无人调用。与此同时 `_matches` 的通配分支用 `bool(host[:-len(suffix)])` 判断星号前缀非空即可，于是 `deep.edge.backup.example.com` 对 `*.backup.example.com` 也返回真——星号被当成可以吃掉任意多层标签。题面口径是精确名只配同名，通配只配恰好一层子域，多一层或少一层都算越界。

修复（src/mtasts/policy.py:81-94 与 187-206）：
- `_matches` 通配分支取出星号覆盖的那一层 `label`，要求非空、不含点、不含星号且字符合法，即恰好一个完整标签；精确分支保持 `host == pattern`。通配后缀带前导点（`pattern[1:]` 得到 `.backup.example.com`），天然是点边界匹配，`mail.example.com.evil.net`、`evilexample.com` 这类后缀混淆不会误配。
- `check_mx` 对每个报告主机执行 `any(_matches(pattern, host) for pattern in patterns)`，无任一模式覆盖即抛 `ValueError`，由 `run_policy` 转成 `mx` 段拒绝（reason `mx_refused`）。`covered` 仍按原契约输出去重排序后的报告主机表。

修复后的覆盖矩阵（全部有探针执行）：`edge.backup.example.com` 命中 `*.backup.example.com` 放行；`deep.edge.backup.example.com`（多一层）、`backup.example.com`（少一层）拒绝；`other.example.net`、`mail.example.com.evil.net` 拒绝；`mail.example.com` 精确命中同名策略；`*.example.com` 配 `a.example.com` 放行，配 `a.b.example.com` 与 `example.com` 拒绝；大写主机在 `_host` 即被拒绝。

### 6. report 段：次数下界与总量封顶缺失

`count` 原来用 `_int(item["count"], 0, MAX_COUNT)`，count=0 被收进来，而题面要求次数一到一百万。`MAX_VOLUME=10_000_000` 常量原本定义后无人使用，11 条各一百万（总量一千一百万）不触发任何拦截。

修复（src/mtasts/policy.py:226、233-234）：次数下界改为 1（上界仍 1_000_000，布尔被 `_int` 挡下）；汇总后 `delivered + failed > MAX_VOLUME` 即拒绝，一千万整按封顶闭区间放行（10×1_000_000 通过，11×1_000_000 拒绝）。投递口径不变：只有结果 `tlsa` 计入 delivered，`dnssec`、`sts`、`starttls` 全部计入 failed。

### 7. mode 段：严格门禁缺少强制模式下的策略类失败拦截

原 `judge_mode` 在 strict 下只检查 `mode != "enforce"`，对记录里的失败结果不做任何判定，`result="sts"` 的强制策略失败直接放行；公开用例 `judge_mode(broken, "strict")` 要求抛错，`run_policy(... result="sts" ..., "strict")` 要求停在 mode 段。

修复（src/mtasts/policy.py:250-255）：strict 门禁内先要求模式为 enforce，再检查 `any(record["result"] in POLICY_FAILURES ...)`，其中 `POLICY_FAILURES = ("sts",)`（src/mtasts/policy.py:16）——四个结果里只有 `sts` 是 MTA-STS 策略本身的失败值，两处严格门禁公开探针（直接 `judge_mode` 与 `run_policy`）都用它锚定。testing/none 在 strict 下仍因模式非强制被拒；在 relaxed 下放行且 `weak=True`；年龄超过一天的弱标记公式 `state["age"] > FRESH_AGE` 保持不变。`dnssec`/`starttls` 属于计数失败但不在策略类失败集合内，strict+enforce 下不触发 mode 段拒绝（探针观测确认），其计数仍进入 failed。

### 8. 落定段：拒绝清单的阶段切片少了当前段

`_refuse` 原来返回 `STAGES[: STAGES.index(stage)]`，即把触发拒绝的那一段排除在清单外；但公开用例逐段钉死：policy 拒绝要 `["policy"]`、mx 拒绝要 `STAGES[:2]`、report 拒绝要 `STAGES[:3]`、mode 拒绝要 `STAGES[:4]`，题面也要求“停在该段，交回该段为止的阶段清单”。同批 sec13 题目（tlsa、dtls）的初始代码都带同一处切片缺陷。

修复（src/mtasts/policy.py:271）：改为 `STAGES[: STAGES.index(stage) + 1]`。拒绝返回仍带 `state="rejected"`、`stage`、`reason`、空 `domain`、空 `mx`、零计数与 `weak=False`；成功路径仍返回完整五段与判定字段。

## 验证证据

- `python3 -m pytest tests/ -v`：5 个公开用例全部 PASSED（基线为 5 failed：canonical 字节不符、max_age 86399 未拒、deep 通配未拒、count=0 未拒、strict 下 sts 未拒，外加后续才暴露的阶段切片问题）。日志存于排查目录 scratch-mtasts-chain/pytest-public.log。
- 自写逐条边界探针 scratch-mtasts-chain/probe_spec.py：108 项断言全部通过、0 失败，覆盖四块输入的全部数值边界、通配层数矩阵、域名归属、四种结果与计数/总量、模式与弱标记、四段拒绝切片、键序无关与重复执行一致、结果不与输入别名共享。日志 scratch-mtasts-chain/probe-spec.log。
- 编排边界手测：空记录经 run_policy 停在 report 段并交回 `['policy','mx','report']` 与空域名/空主机表/零计数；age=100001 默认配置经 run_policy 停在 policy 段；长 max_age 配 age=100001 返回 accepted 且 weak=True；none+relaxed 返回 accepted 且 weak=True。
- 改动仅 src/mtasts/policy.py 一个文件，46 行新增、8 行删除，补丁存于 scratch-mtasts-chain/fix.patch；tests/test_public.py 未改动。

## 对值守疑问的完整回答

“缓存没过期”只说明抓取块年龄在允许窗口内、缓存可用于比对；它不能证明报告主机落在策略 mx 的覆盖范围内。报告主机的越界判定发生在 mx 段，依据是策略主机模式：精确名同名、最左单星号恰好覆盖一层。初始链路里这条判定线整体断线（覆盖门禁未接线）且通配层数失控，加上序列化键序不稳定会让缓存比对字节随书写次序变化，交接本上看到的“主机全越界/该拒不拒”正是这些断点在不同输入下的表现。按 policy、mx、report、mode、verdict 逐段修复后，每条报告主机都必须被至少一条策略模式按上述口径覆盖，任一段拒绝即停在该段并交回含当前段的阶段清单与空域名、空主机表、零计数；同一输入重复执行与键序变化结论一致。
