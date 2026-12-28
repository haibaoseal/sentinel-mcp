"use strict";
const $ = (id) => document.getElementById(id);
const labels = {
  pending: "待审批",
  all: "全部状态",
  approved: "已批准",
  executed: "已执行",
  rejected: "已拒绝",
  expired: "已过期",
  failed: "失败",
  completed: "已完成",
  running: "运行中",
  waiting_approval: "等待审批",
  blocked: "已阻止",
  low: "低风险",
  medium: "中风险",
  high: "高风险",
  critical: "严重",
  operator: "操作员",
  approver: "审批员",
  admin: "管理员",
  viewer: "只读",
};
const views = {
  approvals: ["审批队列", "pending", "all", "executed", "approved", "rejected", "expired", "failed"],
  tasks: ["任务记录", "all", "waiting_approval", "running", "completed", "failed", "blocked"],
  tools: ["工具目录", "all"],
};
const L = (x) => labels[x] || x || "—";
const time = (t) =>
  t
    ? new Date(t + (/(Z|[+-]\d\d:\d\d)$/.test(t) ? "" : "Z")).toLocaleString("zh-CN", { hour12: false })
    : "—";
const el = (tag, text, style) => {
  const n = document.createElement(tag);
  if (text != null) n.textContent = text;
  if (style) n.className = style;
  return n;
};
const act = (text, click, style) => {
  const b = el("button", text, style);
  b.onclick = click;
  return b;
};
function fields(pairs) {
  const d = el("dl");
  for (const [k, v] of pairs) d.append(el("dt", k), el("dd", v ?? "—"));
  return d;
}
function notice(message = "", ok = false) {
  $("alert").textContent = message;
  $("alert").hidden = !message;
  $("alert").toggleAttribute("data-ok", ok);
}
let token = "",
  user = null,
  view = "",
  offset = 0,
  generation = 0,
  selection = 0,
  decision = null,
  submitted = null,
  term = "";
const size = 10;
async function query(path, body, extra = {}, raw = false) {
  const headers = { Authorization: "Bearer " + token, ...extra };
  if (body) headers["Content-Type"] = "application/json";
  const r = await fetch("/v1/" + path, {
    headers,
    method: body ? "POST" : "GET",
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
    redirect: "error",
  });
  if (!r.ok) {
    const payload = await r.json().catch(() => ({}));
    const info = payload.error || payload.detail || {};
    const id = info.detail?.task_id;
    throw Error(
      [r.status, info.message || "请求失败，请核对权限和参数", id && "任务 " + id]
        .filter(Boolean)
        .join(" · "),
    );
  }
  return raw ? r : r.json();
}
fetch("/readyz")
  .then((r) => {
    $("ready").textContent = r.ok ? "服务就绪" : "服务未就绪";
  })
  .catch(() => {
    $("ready").textContent = "服务不可达";
  });
function disconnect() {
  generation++;
  selection++;
  token = "";
  user = null;
  submitted = null;
  decision = null;
  term = "";
  for (const id of ["list", "detail", "identity", "arguments", "decisionAbout", "count", "range"])
    $(id).replaceChildren();
  document.querySelectorAll("form").forEach((f) => f.reset());
  document.querySelectorAll("dialog").forEach((d) => {
    d.close();
    d.querySelector(".error").textContent = "";
  });
  $("workspace").hidden = true;
  $("access").hidden = false;
  $("account").textContent = "连接";
  notice();
  $("key").focus();
}
$("account").onclick = disconnect;
$("login").onsubmit = async (e) => {
  e.preventDefault();
  notice();
  const button = e.target.querySelector("button");
  button.disabled = true;
  token = $("key").value.trim();
  $("key").value = "";
  const ticket = ++generation;
  try {
    const u = await query("whoami");
    if (ticket !== generation) return;
    user = u;
    $("identity").textContent = [u.tenant_id, u.subject, L(u.role)].join(" / ");
    $("account").textContent = "断开";
    $("access").hidden = true;
    $("workspace").hidden = false;
    navigate();
  } catch (err) {
    if (ticket === generation) {
      disconnect();
      notice(err.message);
    }
  } finally {
    button.disabled = false;
  }
};
function navigate() {
  if (!user) return;
  view = Object.hasOwn(views, location.hash.slice(1)) ? location.hash.slice(1) : "approvals";
  document.querySelectorAll("nav a").forEach((a) => {
    if (a.hash === "#" + view) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
  $("title").textContent = views[view][0];
  $("state").replaceChildren(...views[view].slice(1).map((v) => new Option(L(v), v)));
  $("state").hidden = view === "tools";
  $("risk").hidden = view === "tasks";
  $("create").hidden = user.role === "viewer" || view === "tools";
  $("search").placeholder = {
    approvals: "按工具名、标题或编号搜索",
    tasks: "按任务标题或编号搜索",
    tools: "按名称、来源或描述搜索",
  }[view];
  clearFilters();
}
function clearFilters() {
  $("risk").value = "";
  $("state").selectedIndex = 0;
  $("search").value = term = "";
  refresh(0);
}
window.addEventListener("hashchange", navigate);
$("filter").onsubmit = (e) => {
  e.preventDefault();
  term = $("search").value.trim();
  refresh(0);
};
$("search").onsearch = () => {
  if (!$("search").value) {
    term = "";
    refresh(0);
  }
};
$("state").onchange = $("risk").onchange = () => refresh(0);
$("clear").onclick = clearFilters;
$("reload").onclick = () => refresh(offset);
$("next").onclick = () => refresh(offset + size);
$("prev").onclick = () => refresh(Math.max(0, offset - size));
async function refresh(start, flash = "", ok = false) {
  if (!user) return;
  notice(flash, ok);
  offset = start;
  const ticket = ++generation;
  selection++;
  $("list").replaceChildren(el("div", "正在读取…", "empty"));
  $("detail").replaceChildren();
  $("prev").disabled = $("next").disabled = true;
  $("range").textContent = $("count").textContent = "";
  const risk = $("risk").value,
    state = $("state").value;
  try {
    let items, total;
    if (view === "tools") {
      const tools = await query("tools");
      const rows = tools.filter(
        (t) =>
          (!risk || t.risk_level === risk) &&
          [t.name, t.description, t.source].join(" ").toLowerCase().includes(term.toLowerCase()),
      );
      total = rows.length;
      items = rows.slice(start, start + size);
    } else {
      const params = new URLSearchParams({ limit: size, offset: start });
      if (term) params.set("q", term);
      if (view === "approvals" || state !== "all") params.set("status", state);
      if (risk && view === "approvals") params.set("risk", risk);
      ({ items, total } = await query(view + "?" + params));
    }
    if (ticket !== generation) return;
    if (!items.length && start && total)
      return refresh(Math.floor((total - 1) / size) * size, flash, ok);
    $("count").textContent = total + " 项";
    $("prev").disabled = !start;
    $("next").disabled = start + items.length >= total;
    $("range").textContent = total ? start + 1 + "–" + (start + items.length) + " / " + total : "0 / 0";
    $("list").replaceChildren();
    $("list").scrollTop = 0;
    for (const item of items) {
      const row = act("", () => select(item, row, true));
      const line = el("div", null, "itemhead");
      line.append(
        el("strong", item.tool_name || item.name || item.title || item.id),
        el("span", L(item.risk_level || item.status), item.risk_level),
      );
      row.append(
        line,
        el("div", item.task_title || item.description || item.request || item.task_id, "itemtext"),
        el(
          "div",
          item.source ||
            [
              time(item.created_at),
              view === "tasks" ? item.tool_call_count + " 次调用" : L(item.status),
            ].join(" · "),
          "meta",
        ),
      );
      $("list").append(row);
    }
    if (items.length) select(items[0], $("list").firstChild, false);
    else {
      $("list").append(el("div", "当前条件下没有记录", "empty"));
      $("detail").append(el("div", "更换筛选条件，或稍后刷新队列。", "empty"));
    }
  } catch (err) {
    if (ticket === generation) {
      notice(err.message);
      $("list").replaceChildren(el("div", "读取失败，请刷新", "empty"));
    }
  }
}
async function select(item, row, scroll) {
  const ticket = ++selection,
    panel = $("detail");
  for (const b of $("list").children) b.toggleAttribute("aria-current", b === row);
  panel.replaceChildren();
  if (scroll && matchMedia("(max-width:850px)").matches) panel.scrollIntoView({ block: "start" });
  if (view === "tools") {
    panel.append(
      el("h2", item.name),
      el("p", item.description),
      fields([
        ["来源", item.source],
        ["操作", item.action_type],
        ["资源", item.resource_type],
        ["风险", L(item.risk_level)],
        ["默认审批", item.requires_approval ? "需要" : "按策略判断"],
      ]),
      el("p", "实际放行取决于运行时策略和调用参数。"),
    );
    return;
  }
  const id = view === "approvals" ? item.task_id : item.id;
  if (view === "approvals") {
    panel.append(
      el("h2", item.tool_name || "待核对的工具"),
      el("p", item.task_title || id),
      fields([
        ["审批状态", L(item.status) + " · " + L(item.risk_level)],
        ["风险依据", item.risk_reasons.join(" / ") || "未提供"],
        ["创建时间", time(item.created_at)],
        ["任务编号", id],
        ["审批编号", item.id],
      ]),
      el("h3", "提交参数"),
      el("pre", JSON.stringify(item.original_arguments, null, 2)),
    );
    if (item.modified_arguments)
      panel.append(el("h3", "修改后参数"), el("pre", JSON.stringify(item.modified_arguments, null, 2)));
    if (item.status === "pending") {
      if (["approver", "admin"].includes(user.role) && item.tool_name) {
        const actions = el("div", null, "actions");
        actions.append(
          act("审核并批准", () => review(item, true), "primary"),
          act("拒绝", () => review(item, false), "negative"),
        );
        panel.append(actions);
      } else
        panel.append(
          el("p", item.tool_name ? "当前角色无审批权限。" : "工具信息缺失，已暂停页面审批。"),
        );
    } else
      panel.append(
        fields([
          ["审核人员", item.reviewer_id],
          ["审核意见", item.review_comment],
          ["处理时间", time(item.reviewed_at)],
        ]),
      );
  } else {
    panel.textContent = "正在读取任务…";
    try {
      const t = await query("tasks/" + encodeURIComponent(id));
      if (ticket !== selection) return;
      panel.replaceChildren(
        el("h2", t.title),
        el("p", t.request),
        fields([
          ["任务编号", t.id],
          ["状态", L(t.status)],
          ["执行器", t.provider],
          ["创建时间", time(t.created_at)],
        ]),
      );
      if (t.answer || t.error)
        panel.append(el("h3", t.error ? "执行异常" : "任务结果"), el("pre", t.error || t.answer));
      panel.append(el("h3", "工具调用 · " + t.tool_calls.length));
      for (const call of t.tool_calls)
        panel.append(el("p", [call.tool_name, L(call.risk_level), L(call.status)].join(" / "), "mono"));
    } catch (err) {
      if (ticket === selection) panel.textContent = err.message;
      return;
    }
  }
  const bar = el("div", null, "actions"),
    status = el("span"),
    history = el("details");
  const suffix = "?task_id=" + encodeURIComponent(id);
  const check = act("核验审计链", async () => {
    check.disabled = true;
    status.textContent = "核验中…";
    try {
      const r = await query("audit/verify" + suffix);
      status.className = r.ok ? "valid" : "critical";
      status.textContent = r.ok
        ? "通过 · 已核验 " + r.checked + " 条"
        : "链断裂 · " + (r.reason || r.first_bad_seq);
    } catch (err) {
      status.textContent = err.message;
    } finally {
      check.disabled = false;
    }
  });
  const download = act("导出 NDJSON", async () => {
    download.disabled = true;
    anchor.hidden = true;
    status.textContent = "正在读取快照…";
    try {
      const res = await query("audit/export" + suffix, null, {}, true);
      const blob = await res.blob();
      if (ticket !== selection) return;
      const a = el("a");
      a.href = URL.createObjectURL(blob);
      a.download = "audit-" + id + ".ndjson";
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 15000);
      const head = res.headers.get("X-Chain-Head") || "";
      const count = Number(res.headers.get("X-Chain-Checked"));
      if (res.headers.get("X-Chain-Verified") === "true" &&
          Number.isSafeInteger(count) && count > 0 && /^[0-9a-f]{64}$/.test(head)) {
        status.className = "valid";
        status.textContent = "服务端已核验 " + count + " 条，文件待离线复核";
        fingerprint.value = head;
        anchor.hidden = false;
      } else {
        status.className = "critical";
        status.textContent = "快照缺少有效核验信息，文件仅供排查";
      }
    } catch (err) {
      status.textContent = err.message;
    } finally {
      download.disabled = false;
    }
  });
  const anchor = el("label", "导出时的链头 · 请另存至工单，离线复核时用 --head 比对");
  anchor.hidden = true;
  const fingerprint = el("input");
  fingerprint.readOnly = true;
  fingerprint.setAttribute("aria-label", "本次导出的审计链头");
  fingerprint.addEventListener("focus", () => fingerprint.select());
  anchor.append(fingerprint);
  bar.append(check, download, status);
  panel.append(bar, anchor, history);
  history.append(el("summary", "查看审计事件"));
  history.ontoggle = async () => {
    if (!history.open || history.children.length > 1) return;
    const ol = el("ol");
    history.append(ol);
    ol.textContent = "加载中…";
    try {
      const r = await query("audit/events" + suffix + "&limit=50");
      ol.replaceChildren();
      history.firstChild.textContent = "审计事件 · 显示 " + r.items.length + " / " + r.total;
      for (const event of r.items) {
        const li = el("li");
        li.append(
          el("b", "#" + event.seq),
          el("span", event.event_type),
          el("p", time(event.created_at) + " · " + event.actor_type),
        );
        ol.append(li);
      }
    } catch (err) {
      ol.textContent = err.message;
    }
  };
}
function review(item, approve) {
  decision = { item, approve };
  $("decisionForm").reset();
  $("decisionTitle").textContent = (approve ? "批准执行" : "拒绝执行") + " · " + item.tool_name;
  $("decisionAbout").textContent =
    item.task_id +
    (approve ? "　确认后服务将尝试执行工具，可能产生实际业务变更。" : "　拒绝将终止本次工具调用。");
  $("arguments").textContent = JSON.stringify(item.original_arguments, null, 2);
  $("resumeLabel").hidden = !approve;
  $("confirm").textContent = approve ? "确认批准并执行" : "确认拒绝";
  $("decision").querySelector(".error").textContent = "";
  $("decision").showModal();
}
$("create").onclick = () => {
  if (!submitted) {
    $("request").value = "";
    $("idem").value = crypto.randomUUID();
  } else {
    $("request").value = submitted.body;
    $("idem").value = submitted.key;
  }
  $("new").querySelector(".error").textContent = "";
  $("new").showModal();
};
$("request").oninput = () => {
  if (submitted)
    $("idem").value =
      $("request").value.trim() === submitted.body ? submitted.key : crypto.randomUUID();
};
for (const b of document.querySelectorAll(".close")) b.onclick = () => b.closest("dialog").close();
for (const form of document.querySelectorAll("dialog form")) {
  form.closest("dialog").oncancel = (e) => {
    if (form.getAttribute("aria-busy") === "true") e.preventDefault();
  };
  form.onsubmit = async (e) => {
    e.preventDefault();
    const dlg = form.closest("dialog"),
      error = dlg.querySelector(".error");
    const creating = dlg.id === "new",
      content = $(creating ? "request" : "comment").value.trim();
    if (!content) {
      error.textContent = "内容不能为空";
      return;
    }
    if (form.getAttribute("aria-busy") === "true") return;
    const ticket = generation;
    form.setAttribute("aria-busy", "true");
    for (const c of form.elements) c.disabled = true;
    try {
      if (creating) {
        submitted = { body: content, key: $("idem").value };
        const task = await query("tasks", { request: content }, { "Idempotency-Key": submitted.key });
        submitted = null;
        if (!user || ticket !== generation) return;
        dlg.close();
        refresh(0, "任务 " + task.id + " · " + L(task.status), true);
      } else {
        const { item, approve } = decision;
        const r = await query(
          "approvals/" + encodeURIComponent(item.id) + (approve ? "/approve" : "/reject"),
          { comment: content, resume: approve && $("resume").checked },
        );
        if (!user || ticket !== generation) return;
        dlg.close();
        refresh(
          offset,
          [item.tool_name, L(r.status), r.executed ? "已执行工具" : "未执行工具", r.reason]
            .filter(Boolean)
            .join(" · "),
          approve ? r.executed : r.status === "rejected",
        );
      }
    } catch (err) {
      error.textContent = err.message + (creating ? "" : "。若响应中断，请先刷新队列核对执行状态。");
    } finally {
      form.removeAttribute("aria-busy");
      for (const c of form.elements) c.disabled = false;
    }
  };
}
