@@attack_header
    【攻击规则证据】(本束 {HIT}/{SIZE} 条成员命中完整因果攻击规则)

@@axiom_row
      {RID}｜通用公理 {AXIOM}（{TACTIC}：{TITLE}）｜命中 {COUNT} 条｜{DETAIL}

@@motif_row
      {RID}｜2跳基模 {MOTIF}｜命中 {COUNT} 条｜源库精确率 {PRECISION}（攻击/背景 {ATTACK}/{BACKGROUND}，出现在 {SCENARIOS} 个源场景）
        完整两跳：{HOP1}  ⇒  {HOP2}｜关联物理边：{PARTNER}

@@attack_empty
    【攻击规则证据】本束未命中通用攻击公理或完整 2 跳攻击基模

@@benign_prior
    【良性基线对比】本束约 {PCT}% 成员匹配源库高频纯背景模式（历史背景 {BACKGROUND} 次 / 攻击 0 次，覆盖 {SCENARIOS} 个源场景）；若样本中无明确攻击载荷、外联或异常命令行，请勿整束判 all

@@hetero_warning
    【语义混杂提示】本束同时包含多种不同类型对象（{FAMILIES}）；若其中既有疑似攻击边又夹杂管道/日志/系统只读对象，请判 mixed 拆开核查，切勿整束判 all
