import { VulnerabilityRecord } from '../types/aegis';

/** 漏洞自定义字段类型（在资产 5 种类型基础上增加多标签类型以承载「漏洞标签」） */
export type VulnCustomFieldType =
  | 'text'
  | 'textarea'
  | 'select'
  | 'number'
  | 'date'
  | 'tags';

/** 漏洞自定义字段定义（仅用户自定义字段可增删改，与添加漏洞弹框、漏洞详情实时联动，不作为列表列） */
export interface VulnCustomFieldDef {
  id: string;
  key: string;
  label: string;
  fieldType: VulnCustomFieldType;
  /** 当 fieldType 为 select 时的下拉可选项，或 tags 时的推荐快捷标签 */
  options?: string[];
  required: boolean;
  placeholder?: string;
  defaultValue?: string;
  description?: string;
  createdAt: string;
  updatedAt: string;
}

/** 系统自带只读字段元信息（仅在字段管理「系统自带字段」页签展示，不可编辑或删除） */
export interface SystemVulnFieldMeta {
  key: string;
  label: string;
  fieldTypeLabel: string;
  showInTable: boolean;
  showInForm: boolean;
  showInDetail: boolean;
  note: string;
}

/** 漏洞标签自定义字段默认 ID（用于在新增/详情编辑时与 vuln.tags 保持双向同步） */
export const VULN_TAGS_FIELD_ID = 'vcf-tags';
export const VULN_BIZ_UNIT_FIELD_ID = 'vcf-business-unit';
export const VULN_OWNER_FIELD_ID = 'vcf-owner';

export const SYSTEM_VULN_FIELDS: SystemVulnFieldMeta[] = [
  {
    key: 'title',
    label: '漏洞名称',
    fieldTypeLabel: '单行文本',
    showInTable: true,
    showInForm: true,
    showInDetail: true,
    note: '漏洞主标题，用于列表检索与处置追踪',
  },
  {
    key: 'cveId',
    label: '漏洞编号',
    fieldTypeLabel: 'CVE / CNVD / CNNVD',
    showInTable: true,
    showInForm: true,
    showInDetail: true,
    note: '标准漏洞情报编号，用于情报关联与规则匹配',
  },
  {
    key: 'assetIp',
    label: '影响资产 IP',
    fieldTypeLabel: 'IPv4 / IPv6',
    showInTable: true,
    showInForm: true,
    showInDetail: true,
    note: '关联受影响资产节点，驱动资产维度聚合统计',
  },
  {
    key: 'ports',
    label: '端口 / 协议',
    fieldTypeLabel: '网络端点',
    showInTable: true,
    showInForm: true,
    showInDetail: true,
    note: '暴露服务端口与通信协议',
  },
  {
    key: 'severity',
    label: '漏洞等级',
    fieldTypeLabel: '五级信号枚举',
    showInTable: true,
    showInForm: true,
    showInDetail: true,
    note: '关键漏洞 / 紧急 / 高危 / 中危 / 低危',
  },
  {
    key: 'vulnType',
    label: '漏洞类型',
    fieldTypeLabel: '分类枚举',
    showInTable: true,
    showInForm: true,
    showInDetail: true,
    note: '弱口令、远程代码执行、权限提升等风险类型',
  },
  {
    key: 'status',
    label: '漏洞状态',
    fieldTypeLabel: '状态枚举',
    showInTable: true,
    showInForm: true,
    showInDetail: true,
    note: '未修复 / 已修复 / 忽略，驱动处置闭环统计',
  },
  {
    key: 'cvss',
    label: 'CVSS 评分',
    fieldTypeLabel: '动态评分 (0-10)',
    showInTable: false,
    showInForm: false,
    showInDetail: true,
    note: '依据情报源与漏洞严重等级自动评估',
  },
  {
    key: 'exposure',
    label: '暴露面',
    fieldTypeLabel: '网络位置枚举',
    showInTable: false,
    showInForm: false,
    showInDetail: true,
    note: '公网暴露 / 边界网关 / 内网核心，自动关联资产拓扑',
  },
  {
    key: 'affectedPackage',
    label: '受影响组件 / 修复版本',
    fieldTypeLabel: '组件版本指纹',
    showInTable: false,
    showInForm: false,
    showInDetail: true,
    note: '扫描引擎与 SCA 识别的受影响软件包及建议升级版本',
  },
  {
    key: 'discoveredAt',
    label: '漏洞发现时间',
    fieldTypeLabel: '时间戳',
    showInTable: true,
    showInForm: true,
    showInDetail: true,
    note: '首次检出或人工录入的时间节点',
  },
  {
    key: 'fixedAt',
    label: '漏洞修复时间',
    fieldTypeLabel: '时间戳',
    showInTable: false,
    showInForm: true,
    showInDetail: true,
    note: '完成补丁加固并确认修复的时间节点',
  },
  {
    key: 'summary',
    label: '漏洞描述 / 缓解方式',
    fieldTypeLabel: '多行文本',
    showInTable: false,
    showInForm: true,
    showInDetail: true,
    note: '漏洞触发条件、危害分析与临时缓解或升级方案',
  },
  {
    key: 'attachments',
    label: '附件材料',
    fieldTypeLabel: '文件附件',
    showInTable: false,
    showInForm: true,
    showInDetail: true,
    note: '复现截图、扫描报告或整改证明（Word / PDF / 图片）',
  },
];

export const INITIAL_VULN_CUSTOM_FIELDS: VulnCustomFieldDef[] = [
  {
    id: VULN_TAGS_FIELD_ID,
    key: 'vuln_tags',
    label: '漏洞标签',
    fieldType: 'tags',
    options: ['互联网暴露', '核心资产', '弱口令', '待复测', '需虚拟补丁'],
    required: false,
    placeholder: '输入标签后按 Enter 添加，或点选下方推荐标签',
    description: '用于多维度标记风险特征与处置优先级',
    createdAt: '2026-12-01 10:00',
    updatedAt: '2026-12-01 10:00',
  },
  {
    id: VULN_BIZ_UNIT_FIELD_ID,
    key: 'business_unit',
    label: '归属业务单元',
    fieldType: 'select',
    options: ['核心交易网关', '支付清结算', '风控数据部', '基础架构运维', '内部办公支撑'],
    required: false,
    placeholder: '请选择归属业务单元',
    description: '用于业务归属划分与整改通知抄送',
    createdAt: '2026-12-01 10:05',
    updatedAt: '2026-12-01 10:05',
  },
  {
    id: VULN_OWNER_FIELD_ID,
    key: 'remediation_owner',
    label: '整改责任人',
    fieldType: 'text',
    required: false,
    placeholder: '如：林致远 / 支付研发运维组',
    description: '漏洞修复与复测跟进的直接负责人',
    createdAt: '2026-12-01 10:08',
    updatedAt: '2026-12-01 10:08',
  },
  {
    id: 'vcf-ticket-id',
    key: 'ticket_id',
    label: '整改工单号',
    fieldType: 'text',
    required: false,
    placeholder: '如：CHG-20261127-082 / JIRA-SEC-102',
    description: '关联 ITSM / Jira 变更或缺陷修复工单',
    createdAt: '2026-12-01 10:12',
    updatedAt: '2026-12-01 10:12',
  },
  {
    id: 'vcf-due-date',
    key: 'planned_fix_date',
    label: '计划修复日期',
    fieldType: 'date',
    required: false,
    placeholder: '选择计划完成修复的日期',
    description: '整改窗口排期与 SLA 超期预警参考',
    createdAt: '2026-12-01 10:15',
    updatedAt: '2026-12-01 10:15',
  },
  {
    id: 'vcf-retest-result',
    key: 'retest_result',
    label: '复测结论',
    fieldType: 'select',
    options: ['待复测', '复测通过', '仍存在风险', '已实施缓解措施'],
    required: false,
    placeholder: '请选择安全复测结论',
    description: '修复或缓解后的回归验证结果',
    createdAt: '2026-12-01 10:20',
    updatedAt: '2026-12-01 10:20',
  },
  {
    id: 'vcf-remark',
    key: 'disposition_remark',
    label: '处置备注',
    fieldType: 'textarea',
    required: false,
    placeholder: '补充变更窗口、虚拟补丁说明或误报核销依据',
    description: '记录非标准化处置背景与协同沟通结论',
    createdAt: '2026-12-01 10:25',
    updatedAt: '2026-12-01 10:25',
  },
];

/** 将多标签自定义字段字符串解析为去重标签数组 */
export function parseTagFieldValue(raw?: string | null): string[] {
  if (!raw) return [];
  const seen = new Set<string>();
  const result: string[] = [];
  raw
    .split(/[,，、\n]/)
    .map((s) => s.trim())
    .filter(Boolean)
    .forEach((tag) => {
      if (!seen.has(tag)) {
        seen.add(tag);
        result.push(tag);
      }
    });
  return result;
}

/** 将标签数组序列化为自定义字段存储字符串 */
export function serializeTagFieldValue(tags: string[]): string {
  return Array.from(new Set(tags.map((t) => t.trim()).filter(Boolean))).join(', ');
}

/** 为初始化漏洞记录补齐默认自定义字段值（保留原有 tags / businessUnit / owner 数据） */
export function hydrateSeedVulnCustomFields(
  records: VulnerabilityRecord[]
): VulnerabilityRecord[] {
  const sampleTickets = [
    'CHG-20261127-082',
    'JIRA-SEC-2041',
    'CHG-20261129-019',
    'ITSM-2026-0894',
    'JIRA-SEC-1988',
  ];
  const sampleDueDates = [
    '2026-12-05',
    '2026-12-08',
    '2026-12-10',
    '2026-12-15',
    '2026-12-18',
  ];
  const sampleRemarks = [
    '已下发边界阻断虚拟补丁，计划在周五凌晨 02:00 核心维护窗口完成 OpenSSH 平滑升级。',
    '已完成来源白名单收敛，等待支付研发完成主从滚动升级后触发复测。',
    '灰度环境已完成组件升级，待 SecOps 回归验证通过后闭环。',
    '已通过主机微隔离限制 5432 仅允许内网业务节点访问，列入下个版本补丁窗口。',
    '已通知资产负责人核查受影响组件版本并排期加固。',
  ];

  return records.map((rec, idx) => {
    const inferredTags =
      rec.tags && rec.tags.length > 0
        ? rec.tags
        : [
            ...(rec.exposure === '公网暴露' ? ['互联网暴露'] : []),
            ...(rec.severity === 'critical' && rec.priority === 'urgent'
              ? ['核心资产', '需虚拟补丁']
              : rec.severity === 'critical'
                ? ['核心资产']
                : []),
            ...(rec.vulnType === '弱口令' || rec.title.includes('弱口令') ? ['弱口令'] : []),
            ...(rec.status === 'pending' ? ['待复测'] : []),
          ].slice(0, 3);

    const retestResult =
      rec.status === 'fixed'
        ? '复测通过'
        : rec.status === 'contained'
          ? '已实施缓解措施'
          : rec.status === 'pending'
            ? '待复测'
            : idx % 3 === 0
              ? '待复测'
              : '';

    const seeded: Record<string, string> = {
      ...(rec.customFields ?? {}),
    };

    if (!seeded[VULN_TAGS_FIELD_ID] && inferredTags.length > 0) {
      seeded[VULN_TAGS_FIELD_ID] = serializeTagFieldValue(inferredTags);
    }
    if (!seeded[VULN_BIZ_UNIT_FIELD_ID] && rec.businessUnit) {
      seeded[VULN_BIZ_UNIT_FIELD_ID] = rec.businessUnit;
    }
    if (!seeded[VULN_OWNER_FIELD_ID] && rec.owner) {
      seeded[VULN_OWNER_FIELD_ID] = rec.owner;
    }
    if (!seeded['vcf-ticket-id'] && idx < 6) {
      seeded['vcf-ticket-id'] = sampleTickets[idx % sampleTickets.length];
    }
    if (!seeded['vcf-due-date'] && rec.status !== 'fixed' && rec.status !== 'ignored') {
      seeded['vcf-due-date'] = sampleDueDates[idx % sampleDueDates.length];
    }
    if (!seeded['vcf-retest-result'] && retestResult) {
      seeded['vcf-retest-result'] = retestResult;
    }
    if (!seeded['vcf-remark'] && idx < 5) {
      seeded['vcf-remark'] = sampleRemarks[idx % sampleRemarks.length];
    }

    return {
      ...rec,
      tags: inferredTags,
      customFields: seeded,
    };
  });
}
