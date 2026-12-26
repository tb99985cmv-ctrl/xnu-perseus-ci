# CDC-1 状态与待办（供下一轮直接接续）

## 已完成
- 补丁内核已被 UniXNU 加载器接受（`Invalid Parameter` 消失，handoff 绿方块正常）
- `_pmap_startup` 两处 `brk #0xbffc` 已 NOP：`0x4adfbd8`、`0x4adfc28`
- 找到可用代码空间（cave）：内核文件偏移 `0x5225154`，长度 `0x2eac`（11948B），VA `0xfffffff00c229154`，PA `0x85265154`
- blob 注入 + hook 全部验证通过：`0x4adfbd8` 的 NOP → `bl cave`，编码 `941d155f`（偏移 `0x74557c`），blob 528B
- FAT 就地改字节 + 只重压变化块（78/86），容器回解 md5 一致；镜像 42397696B、md5 `490e6317679515f2cccf9df584ec0cd0`

## 本轮实测结果
- `fastboot boot` 成功（1.31s），但 PC 侧没有任何新 USB 设备出现
- 判断：ABL 在 ExitBootServices 时关掉了 USB3 GCC 时钟与 QUSB2 PHY 供电，`GSNPSID` 读到 0 → blob 保护返回，未执行 `DCTL.run_stop`

## 下一轮必须补的三块（顺序不能换）
1. GCC 时钟（SDM845，base `0x00100000`）：`USB30_PRIM` 的 master / sleep / mock-utmi 三路使能 + 复位释放
2. QUSB2 PHY（base `0x088e2000`）：`PORT_POWERDOWN` 的 `POWER_DOWN`(bit0) 清零使能，配置表用 `qusb2_v2` 的 tbl，PLL 锁定位 `BIT(5)`
3. EP0 传输环 + CDC 描述符（设备/配置/CDC 功能），SET_LINE_CODING 空应答

## 已固定的 DWC3 寄存器（base `0x0A600000`，core 在 `+0xc100`）
- GCTL `0xC110`、GSTS `0xC118`、GSNPSID `0xC120`、GUSB2PHYCFG0 `0xC200`
- GTXFIFOSIZ(n) `0xC300+4n`、GRXFIFOSIZ(n) `0xC380+4n`
- GEVNTADRLO/HI `0xC400/0xC404`、GEVNTSIZ `0xC408`、GEVNTCOUNT `0xC40C`
- DCFG `0xC700`、DCTL `0xC704`、DEVTEN `0xC708`、DSTS `0xC70C`、DALEPENA `0xC720`
- DEP(n) `0xC800+16n`：DEPCMDPAR2/1/0 与 DEPCMD(`+0x0C`)

## 诊断字
- blob 把阶段写入 `pa 0x85265F54`（cave+0xE00）：`0xD1D1D1D1`=GSNPSID 读 0，`id|0x01xxxxxx`=GCTL/DCFG 已写，`id|0x02xxxxxx`=run_stop 已发，`id|0x04xxxxxx`=收到事件
