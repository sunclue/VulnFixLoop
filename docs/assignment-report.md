# 杞欢瀹夊叏澶т綔涓氾細VulnFixLoop 鑷姩鍖栨紡娲炰慨澶?Agent 鈥斺€?鐪熷疄鎵ц灞備笌绔埌绔疄楠屾姤鍛?
> 浣滆€咃細鎴愬畻鍒氾紙鐢?/ Harness 妯″潡璐熻矗浜猴級銆€鏃ユ湡锛?026-12-13
> 浠撳簱锛歚D:\SE\VulnFixLoop`锛堝垎鏀?`codex/harness-a`锛夈€€璇勬祴鏁版嵁锛歋EC-Bench
> 鎶ュ憡涓殑鏁版嵁鍧囨潵鑷湰鏈虹湡瀹?Docker 鎵ц涓?`runs/`銆乣acceptance-logs/` 褰掓。锛屾湭浣跨敤妯℃嫙鏁版嵁鍐掑厖鐪熷疄缁撴灉銆?
## 鎽樿

VulnFixLoop 鏄竴涓熀浜?LangGraph 鐨勮嚜鍔ㄥ寲婕忔礊淇 Agent锛氫粠鍏紑婕忔礊鎻忚堪涓庢簮鐮佸揩鐓у嚭鍙戯紝鐢?Diagnosis 妯″潡瀹氫綅鏍瑰洜锛孭atcher 鐢熸垚鍊欓€夎ˉ涓侊紝Harness 鍦ㄧ湡瀹炴瀯寤虹幆澧冧腑鎵ц鈥滄墦琛ヤ竵 鈫?缂栬瘧 鈫?鍘?PoC 澶嶇幇鈥濓紝Verification 渚濇嵁瀹㈣鎵ц璁板綍鍒ゅ畾瀹夊叏涓庡洖褰掔粨璁猴紝澶辫触鏃舵寜鍘熷洜鍥為€€鍒版牴鍥犳垨琛ヤ竵闃舵杩唬锛岀洿鑷充慨澶嶆垚鍔熸垨棰勭畻鑰楀敖銆傝瘎娴嬮噰鐢?SEC-Bench 瀹樻柟闀滃儚涓庡厓鏁版嵁銆?
鏈汉璐熻矗 Harness锛堢湡瀹炴墽琛屽眰锛変笌瀹為獙鐜锛氬畬鎴?WSL2 + Docker + 闅旂瀹瑰櫒鎵ц銆佹渚嬪叕寮€/绉佹湁鍙岃鍥俱€丟0 楠屾敹闂ㄧ銆佽祫婧愰噰鏍蜂笌娓呯悊銆佺绾垮噯澶囦笌楠屾敹鑴氭湰锛涘弬涓庨泦鎴?Diagnosis 鍒嗘敮骞舵惌寤虹湡瀹炴渚嬬殑 Agent 绔埌绔叆鍙ｃ€傛湰鎶ュ憡缁欏嚭璇ユ墽琛屽眰鐨勯獙鏀剁粨鏋滀笌 3 涓湡瀹炴渚嬶紙njs / mruby / faad2锛変笂鐨勭鍒扮瀹為獙缁撴灉銆佸け璐ュ垎鏋愪笌灞€闄愩€?
## 1 椤圭洰鑳屾櫙涓庣洰鏍?
- 鐩爣锛氳 Agent 瀹屾垚鈥滃垎鏋愭紡娲炴牴鍥?鈫?鐢熸垚琛ヤ竵 鈫?鐙珛楠岃瘉 鈫?鏍规嵁澶辫触鍘熷洜杩唬鈥濈殑闂幆銆?- 璇勬祴锛歋EC-Bench锛?00 鏉?eval锛屽惈 CVE / OSS-Fuzz 涓ょ被锛夛紝浣跨敤瀹樻柟婕忔礊闀滃儚 `hwiwonlee/secb.eval.x86_64.<instance>:patch`锛屼互鈥滃師 PoC 鏄惁琚樆鏂€濆榻愬畼鏂?`strict` 鍙ｅ緞銆?- 鍒嗗伐锛氱敳 Harness/鎵ц鐜锛涗箼 Diagnosis锛涗笝 Patcher/Orchestrator锛涗竵 Verification/Eval銆?
## 2 绯荤粺鏋舵瀯锛堟湰浜虹浉鍏抽儴鍒嗭級

```text
CaseInput锛堝叕寮€瑙嗗浘锛氭弿杩?蹇収/base_commit/work_dir/sanitizer锛?   鈹?   鈻?build_graph(LangGraph)
prepare 鈹€鈹€鈻?diagnose(涔? 鈹€鈹€鈻?patch(涓? 鈹€鈹€鈻?verify(涓? 鈹€鈹€鈻?finish
                鈻?                             鈹?                鈹斺攢鈹€鈹€鈹€鈹€ 鏍瑰洜鍐茬獊鏃跺洖閫€ 鈼勨攢鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹?  锛堣ˉ涓佸け璐ュ垯鍥為€€ patch锛?   鈹?   鈻?娉ㄥ叆
DockerHarness锛堢敳锛夛細鐪熷疄瀹瑰櫒鍐?apply 鈫?build 鈫?repro 鈫?functional/variant
  鈹溾攢 姣忓€欓€夌嫭绔嬪鍣紝鏃犲涓绘満鎸傝浇锛宑ap-drop/鏃犵綉缁?no-new-privileges
  鈹溾攢 瀹屾暣鏃ュ織钀界洏銆乻anitizer 鍏ㄩ噺鎵弿銆?KB 鎽樿銆佽秴鏃朵笌娓呯悊
  鈹斺攢 璧勬簮閲囨牱锛歝group memory.peak銆乨ocker inspect --size
```

- 鍏紑/绉佹湁鐗╃悊闅旂锛歚data/public/<case_id>` 鍙惈鑴辨晱鎻忚堪銆佹棤 `.git` 婧愮爜蹇収鍜屽熀绾?sanitizer 瑙傛祴锛沗data/private/<case_id>` 淇濆瓨鍘熷鍏冩暟鎹€乣gold.diff` 涓庨獙鏀舵棩蹇椼€侶arness 鍦ㄥ姞杞藉叕寮€妗堜緥鏃舵牎楠岃秺鐣屻€丆VE/淇鎻愪氦娉勯湶涓庣鍙烽摼鎺ャ€?- 澶氶樁娈垫墽琛岋細`secb patch`銆乣secb build`銆乣secb repro` 渚濇涓茶骞剁煭璺紱姣忛樁娈佃緭鍑虹嫭绔?`ExecutionRecord`锛坄stage/status/reason_code/returncode/log_ref/detail`锛夛紝涓氬姟鍒ゅ畾浜ょ粰 Verification锛孒arness 涓嶅仛瑁佸垽銆?
## 3 瀹為獙鐜

| 椤圭洰 | 閰嶇疆 |
|---|---|
| 瀹夸富 | Windows + WSL2锛圲buntu 22.04.5 LTS锛屽唴鏍?6.6.87.2-microsoft-standard-WSL2锛?|
| 瀹瑰櫒 | Docker Engine 29.10.2锛坈ontainerd 闀滃儚瀛樺偍锛宑ontainerd 2.4.3锛?|
| Python | WSL Python 3.13.15锛坲v 绠＄悊锛夛紱Windows 绂荤嚎娴嬭瘯 Python 3.12.10 |
| 鏁版嵁鐩?| 256 GiB 绋€鐤?ext4 鏂囦欢锛屾寕杞借嚦 `/var/lib/vulnfixloop`锛涘厛 256 GiB銆丏ocker/containerd 鏁版嵁鐩綍涓?Linux venv 鍧囧湪鍏朵腑 |
| 璇勬祴鏁版嵁 | SEC-Bench 瀹樻柟 JSONL锛坮evision `11422e77...`锛?00 CVE + 100 OSS-Fuzz锛?|
| 缃戠粶 | 鏍″洯缃戯紱Docker Hub 鐩磋繛涓嶅彲鐢紝闀滃儚缁忓叕寮€ registry 闀滃儚涓嬭浇锛汸yPI 缁忔竻鍗庨暅鍍?|

宸ョ▼闂涓庤В鍐筹紙鎽樿锛夛細

1. **闀滃儚淇濆瓨锛坄docker commit`锛夎秴鏃?*锛氭棫瀹炵幇鍥哄畾 120 绉掕秴鏃躲€傜湡瀹?njs 妗堜緥鍙傝€冭ˉ涓佹瀯寤哄悗锛屽鍣ㄥ彲鍐欏眰鎻愪氦瓒呰繃 120 绉掞紝G0 鐩存帴澶辫触銆傚皢瓒呮椂鏀逛负鍙厤缃紙`commit_timeout_s`锛岄粯璁?900 绉掞紝CLI `--commit-timeout-s`锛夛紝骞惰ˉ鍏呭崟娴嬮攣瀹氳鍙傛暟浼犻€掋€?2. **鎵ц鐩?I/O 鐡堕**锛氬垵濮嬫妸 Docker 鏁版嵁鐩樻斁鍦?E 鐩?USB 3.1 鏈烘纭洏锛宍dd` 鐩存帴鍐欎粎绾?6 MB/s锛岄暅鍍忔媺鍙栦笌闀滃儚淇濆瓨闇€鏁板崄绉掑埌鏁板垎閽燂紝`docker commit` 瀹炴祴瓒呰繃 7 鍒嗛挓浠嶆湭瀹屾垚銆傚皢鏁版嵁鐩樿縼鍒?D 鐩?NVMe SSD锛堝疄娴?85鈥?9 MB/s锛夛紝骞跺湪鏂囨。涓庡畨瑁呰剼鏈腑鍥哄寲 SSD 瑕佹眰锛涙棫 ext4 鏁版嵁涓嶅啀澶嶇敤锛岄暅鍍忓湪鏂扮洏閲嶆柊鎷夊彇銆?3. **缃戠粶璁块棶鍙楅檺**锛欴ocker Hub銆丟itHub 鐩磋繛涓嶅彲鐢ㄣ€傞暅鍍忔敼鐢ㄥ叕鍏?registry 闀滃儚鎷夊彇骞舵寜瀹樻柟 tag 閲嶆柊鎵撴爣绛撅紱PyPI 浣跨敤娓呭崕闀滃儚锛汥iagnosis 鍒嗘敮浠?GitHub 鑾峰彇鍚庢湰鍦板悎骞讹紝涓嶄緷璧栬瘎娴嬫湡缃戠粶銆?4. **妯″潡闆嗘垚**锛歚feat/diagnosis-agent` 鍒嗘敮鍚堝苟杩?`codex/harness-a`锛宮ock 鍦烘櫙鏀圭敤 `mock_diagnosis`锛岀湡瀹炲叆鍙ｄ娇鐢?LLM Diagnosis锛涗负琛ヤ竵鐢熸垚澶辫触澧炲姞 `CandidateGenerationError` 鐨勭紪鎺掔骇闄嶇骇锛堣璐﹀悗浠?`budget_exhausted` 鏀跺熬锛屼繚鐣欒建杩癸級銆?

## 4 真实执行层验收（G0 / R0 / 错误透传 / 清理）

### 4.1 case-001（njs.cve-2023-27727）完整验收：通过

验收产物：E:\VulnFixLoop\data\private\acceptance-logs\acceptance-case-001-4f86e458\report.json（cceptance_passed=true）。

| 检查 | 结果 | 实测 |
|---|---|---|
| G0 gold：参考补丁 apply/build/repro | 通过 | apply 1.96 s，build 7.65 s，repro 0.90 s |
| G0 gold：:gold 镜像保存 | 通过 | commit 7.40 s（页缓存已热；冷缓存首次约 192 s） |
| G0 empty：空补丁 apply/build | 通过 | apply 5.17 s，build 8.10 s |
| G0 empty：原 PoC 触发漏洞 | 通过 | ASan SEGV，sanitizer_triggered（0.43 s） |
| R0：gold 镜像功能冒烟 | 通过 | `njs -h` 退出码 0（0.37 s） |
| 最终输入替换接口冒烟 | 通过 | variant / functional 均复用原 PoC 跑通（明确不计 held-out 证据） |
| 错误透传：不可应用的 diff | 通过 | pply_failed → Verification candidate_failed |
| 错误透传：注入 `#error` 的 diff | 通过 | uild_failed → Verification candidate_failed |
| 错误透传：不存在的镜像 | 通过 | infra_error → Verification infra_error |
| 容器清理 | 通过 | docker ps -a --filter name=vfl- 为空，
o_remaining_containers=true |
| 离线单测 | 通过 | Windows 3.12.10 与 Linux 3.13.15 各 74 项 |

### 4.2 镜像保存超时的根因与修复

- 旧实现：`build_gold_image` 中 `docker commit` 固定 120 s 超时。真实 njs 参考补丁构建后，第一次 `docker commit` 在 USB-HDD 数据盘上超过 120 s，G0 直接失败（旧日志 `g0-case-001-ed1e89f0`）。
- 根因：Docker 29（containerd 镜像存储）的 `docker commit` 首次提交需要遍历整个容器根文件系统计算差异层；在 3.9 GB 镜像 + 慢速数据盘上，耗时可达数分钟，与 120 s 硬编码超时冲突。
- 修复：`DockerHarness(commit_timeout_s=900)` 可配置，CLI 增加 `--commit-timeout-s`，并补充单测锁定参数传递。实测：冷页缓存首次 commit 约 192 s，热缓存 7.4 s，均远低于 900 s。
- 同时把 Docker/containerd 数据盘从 E 盘 USB 3.1 机械硬盘（直接写约 6 MB/s）迁移到 D 盘 NVMe SSD 的全新 ext4 稀疏文件（写 85–99 MB/s），并在安装脚本与交接文档中固化“数据盘必须位于 SSD”。

### 4.3 镜像完整性事故与恢复

在无外网/直连 Docker Hub 不可用的环境里，镜像通过公共 registry 镜像拉取。一次拉取被中断后重试，得到的 njs 镜像出现“文件存在但内容为 0 字节”的坏快照（`/usr/local/bin/secb`、`/testcase/poc.js` 均为 0 字节），导致 `secb patch/build/repro` 变成空操作而表面上“全部成功”。通过旧 ext4 数据盘导出的官方镜像 tar 恢复（`docker save`/`docker load`）并复核 secb 与 PoC 文件非空后，case-001 验收才真实通过。此后 mruby/faad2 镜像均先做同样的非空校验再进入验收，并新增 `scripts/recover-image-layers.py`：从旧 containerd 内容库/分段缓存回收已验证层，缺失小层用支持 Range 的镜像站补齐，全部经 SHA-256 校验后通过 containerd 摄入，避免大层下载停滞导致整条验收卡死。
