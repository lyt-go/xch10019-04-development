# 野生动物追踪与研究系统

生态学家、野外考察队员和数据分析师共同追踪野生动物活动轨迹，记录行为观测数据，分析种群迁徙规律后按研究周期汇总报告。

界面使用 Vue 3 + Vite + TypeScript，服务使用 FastAPI（Python）。
两边各自独立启动，前端 dev server 已关掉自动打开页面，启动后按终端打印的地址手工打开。

## 目录结构

```text
.
├── frontend/                 Vue 3 + Vite + TypeScript 前端
│   ├── src/views/WorkbenchView.vue|tsx  全部模块共享工作台
│   ├── src/data/modules.ts              18个业务模块配置
│   ├── src/api/              统一请求封装
│   └── vite.config.ts        dev server 配置（open: false）
├── backend/                  FastAPI（Python） 后端
│   ├── app/routers/resource.py  通用查询/导出/登记/动作接口
│   ├── app/services/<key>.py    每个模块独立领域逻辑
│   ├── app/services/base.py     共享服务骨架
│   └── app/store.py          内存数据仓库与示例数据
├── .gitignore
└── docker-compose.yml
```

## 启动

### 后端

```bash
cd backend
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
./run.sh
```

健康检查：`curl http://127.0.0.1:8000/api/health`

### 前端

```bash
cd frontend
npm ci
npm run dev
```

前端默认监听 `http://127.0.0.1:5173/`，dev server 不会自动打开浏览器，
需要自己访问。`/api` 由 vite 代理到后端 `http://127.0.0.1:8000`。

## 业务模块

| 模块 | 目录 | 业务对象 | 主要字段 |
| --- | --- | --- | --- |
| 物种登记 | `species_register` | 物种档案 | 物种名称、保护等级、分布区域 |
| 追踪设备 | `tracking_device` | 设备档案 | 设备编号、设备类型、佩戴对象 |
| 位置记录 | `location_record` | 位置数据 | 设备编号、经纬度、海拔高度 |
| 行为观测 | `behavior_observe` | 观测记录 | 观测对象、行为类型、起止时间 |
| 栖息地调查 | `habitat_survey` | 调查数据 | 调查区域、植被类型、水源距离 |
| 种群普查 | `population_census` | 普查记录 | 普查区域、目标物种、调查方法 |
| 迁徙路线 | `migration_track` | 迁徙路径 | 追踪个体、起点区域、途经区域 |
| 救护记录 | `rescue_record` | 救护档案 | 救护对象、发现地点、伤病情況 |
| 遗传样本 | `genetic_sample` | 样本档案 | 样本编号、来源个体、样本类型 |
| 巡护记录 | `patrol_record` | 巡护日志 | 巡护路线、巡护人员、发现情况 |
| 影像档案 | `photo_archive` | 影像记录 | 拍摄对象、拍摄地点、影像类型 |
| 研究成果 | `research_output` | 研究产出 | 成果标题、研究主题、作者团队 |
| 威胁评估 | `threat_assessment` | 评估报告 | 评估对象、威胁类别、威胁程度、判定单ID、规则凭据编号、签发处理结论 |
| 干扰阈值规则 | `disturbance_threshold` | 阈值规则版本 | 调查区域、干扰阈值、版本号、生效日期、状态 |
| 干扰判定单 | `disturbance_determination` | 判定单 | 调查区域、观测强度、干扰阈值、干扰等级、规则凭据、规则快照 |
| 巡护交接 | `patrol_handoff` | 交接条目 | 交接单号、排查区域、干扰等级、关联评估报告ID、状态 |
| 装备管理 | `equipment_mgmt` | 装备档案 | 装备名称、装备类型、购入日期 |
| 公众宣教 | `public_education` | 宣教资料 | 资料名称、宣教主题、目标受众 |
| 合作项目 | `cooperation_project` | 项目档案 | 项目名称、合作机构、项目周期 |
| 数据分析 | `data_analysis` | 分析记录 | 分析主题、数据来源、分析方法 |
| 年度总结 | `annual_summary` | 总结报告 | 报告年份、覆盖物种、主要发现 |

## 约定

- 全部模块共享`frontend/src/views/WorkbenchView.vue|tsx`和一套资源路由。
- 各模块的校验和状态流转位于对应的服务文件中。
- 列表接口统一返回 `{ items, total, page, size }`，动作接口统一返回 `{ ok, message }`。
- 状态流转只允许在 `app/services` 里改，路由层不做业务判断。

## 威胁评估签发流程

签发缺少栖息地调查的严重度依据时，按「干扰判定单 → 签发处理 → 巡护交接」串联：

1. **阈值规则（`disturbance_threshold`）**：按调查区域归属维护带生效日期的版本。
   选版只匹配本区域已发布、生效日期不晚于基准日期的最新一版；邻区（含更严阈值）不参与。
2. **提交签发请求**（`POST /api/threat_assessment/{id}/submit-issuance`）：评估中/需重签的报告
   按栖息地调查区域与调查日期选版，生成干扰判定单并冻结规则快照。归类口径固定可复算：
   观测强度 `< 阈值` 为低干扰，`>= 阈值`（含恰好等于）为高干扰；严重度由判定等级映射。
   旧报告没有判定单时不阻断，保留原人工填写的威胁程度。
3. **签发处理**（`POST /api/threat_assessment/{id}/issue`）：用当前生效规则复核规则切换。
   引用版本已失效且当前规则下归类变化时，不能交给下一班巡护——报告转「需重签」，
   交接单标「待重签」且禁止领取；归类不变则直接签发。
4. **重签入口**（`POST /api/threat_assessment/{id}/reissue`）：需重签报告退回「评估中」，
   评估人重新提交后默认按当前日期选新版规则，旧判定单作废、新交接单生成。
5. **巡护交接（`patrol_handoff`）**：签发通过后生成下一班条目，接班人领取排查区域；
   打开已签发报告可经 `GET /api/threat_assessment/{id}/recompute` 按快照复算同一等级，
   保证一份签发结果的严重度与其引用规则版本始终一致。

所有跨模块写入在 `store.edit_many` 单事务内完成；阈值比较统一使用 `Decimal`，
避免 7.9 / 8.0 / 8.1 等边界值出现浮点归类歧义。
