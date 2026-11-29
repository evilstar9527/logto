async function showLogs() {
  const panel = document.querySelector("#logs");
  const response = await fetch("/manage/api/logs?page=1&page_size=20");
  if (!response.ok) throw new Error();
  const logs = await response.json();
  if (!logs.length) {
    panel.textContent = "暂无审计记录";
    return;
  }
  const table = document.createElement("table");
  const row = (values, heading = false) => {
    const tr = table.insertRow();
    for (const value of values) {
      const cell = document.createElement(heading ? "th" : "td");
      cell.textContent = value ?? "—";
      tr.append(cell);
    }
  };
  row(["时间", "事件", "用户 ID", "应用 ID"], true);
  for (const log of logs)
    row([
      new Date(log.createdAt).toLocaleString(),
      log.key,
      log.payload?.userId,
      log.payload?.applicationId,
    ]);
  panel.replaceChildren(table);
}
showLogs().catch(() => {
  document.querySelector("#logs").textContent = "读取审计记录失败";
});
SwaggerUIBundle({
  url: "/manage/spec",
  dom_id: "#api",
  validatorUrl: null,
  queryConfigEnabled: false,
  docExpansion: "none",
  filter: true,
  persistAuthorization: false,
  requestInterceptor(request) {
    if (new URL(request.url, location.href).origin !== location.origin)
      throw new Error("Invalid destination");
    request.headers["X-Hushed-Admin"] = "1";
    return request;
  },
});
