
(() => {
  const element = id => document.getElementById("device-" + id);
  const modes = {"GLOBAL": "global", "CUSTOM": "custom", "FULL VPN": "full", "DIRECT": "direct"};
  let state, editing, timer;
  const message = value => { element("status").textContent = value; };

  async function request(url, body) {
    const response = await fetch(url, body ? {
      method: "POST",
      headers: {"Content-Type": "application/json", "X-SBUI": "1"},
      body: JSON.stringify(body)
    } : {cache: "no-store"});
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Ошибка WebUI");
    return result;
  }

  function render() {
    const profiles = new Map(state.devices.map(device => [device.ip, device]));
    const online = new Map(state.neighbors.map(device => [device.ip, device]));
    const ips = [...new Set([...profiles.keys(), ...online.keys()])];
    ips.sort((a, b) => Number(a.split(".").at(-1)) - Number(b.split(".").at(-1)));
    const counts = Object.fromEntries(Object.keys(modes).map(mode => [mode, 0]));
    const query = element("search").value.trim().toLowerCase();
    const filter = element("filter").value;
    const list = element("list");
    list.replaceChildren();
    for (const ip of ips) {
      const profile = profiles.get(ip);
      const observation = online.get(ip);
      const mode = profile?.mode || "GLOBAL";
      const mac = observation?.mac || profile?.mac || "";
      const name = profile?.name || ip;
      counts[mode]++;
      if ((filter && filter !== mode) || ![name, ip, mac].join(" ").toLowerCase().includes(query)) continue;
      const row = document.createElement("div");
      row.className = "device-row device-item";
      const badge = document.createElement("span");
      badge.className = "device-mode " + modes[mode];
      badge.textContent = mode;
      const info = document.createElement("span");
      const seen = observation?.last_seen ? " · " + new Date(observation.last_seen * 1000).toLocaleString() : "";
      const changed = profile?.mac && observation?.mac && profile.mac !== observation.mac;

      info.className = "device-label";
      info.textContent = name;
      const details = document.createElement("small");
      details.textContent = [mac, changed ? "MAC изменился" : ""].filter(Boolean).join(" · ");
      info.append(details);
      const address = document.createElement("span");
      address.className = "device-mono";
      address.textContent = ip;
      const availability = document.createElement("span");
      availability.className = observation?.reachable ? "device-reachable" : "hint";
      availability.textContent = (observation?.reachable ? "● Доступно" : "Статус неизвестен") + seen;
      const action = document.createElement("button");
      action.type = "button";
      action.className = "ghost";
      action.textContent = profile ? "Изменить" : "Настроить";
      action.onclick = () => openEditor(profile || {ip, mac}, Boolean(profile));
      row.append(info, address, badge, availability, action);
      list.append(row);
    }
    element("counts").replaceChildren(...Object.entries(counts).map(([mode, count]) => {
      const badge = document.createElement("span");
      badge.className = "device-mode " + modes[mode];
      badge.textContent = mode + " " + count;
      return badge;
    }));
    document.getElementById("tunnel-policies").textContent = counts.CUSTOM + counts["FULL VPN"];
    if (!list.childElementCount) list.textContent = "Устройства не найдены";
    element("capability").textContent = state.full_vpn.reason;
    element("rollback").disabled = !state.can_rollback;
  }

  function ruleText(rules) {
    return rules.map(rule => rule.action + " " + (rule.suffix ? "" : "=") + rule.domain).join("\n");
  }

  function openEditor(profile = {}, saved = false) {
    editing = {ip: saved ? profile.ip : null, revision: state.revision};
    element("editor").hidden = false;
    element("name").value = profile.name || "";
    element("ip").value = profile.ip || "";
    element("mac").value = profile.mac || "";
    element("mode").value = profile.mode || "GLOBAL";
    element("inherit").checked = profile.inherit !== false;
    element("rules").value = ruleText(profile.rules || []);
    element("custom").hidden = element("mode").value !== "CUSTOM";
    element("delete").hidden = !saved;
    element("copy").replaceChildren(new Option("Выбрать устройство", ""), ...state.devices
      .filter(device => device.ip !== profile.ip && device.rules.length)
      .map(device => new Option(device.name ? device.name + " (" + device.ip + ")" : device.ip, device.ip)));
    element("name").focus();
  }

  function closeEditor() {
    element("editor").hidden = true;
    editing = null;
  }

  async function refresh(poll = false) {
    window.clearTimeout(timer);
    try {
      state = await request("/api/devices");
      render();
      if (!poll || state.status.ok !== null) message(state.status.message);
      if (state.status.ok === null) timer = window.setTimeout(() => refresh(true), 2000);
    } catch (error) {
      message(error.message);
    }
  }

  async function change(url, body) {
    try {
      await request(url, body);
      closeEditor();
      await refresh();
    } catch (error) {
      message(error.message);
    }
  }

  element("editor").onsubmit = event => {
    event.preventDefault();
    let rules;
    try {
      rules = element("rules").value.split("\n").map(line => line.trim()).filter(Boolean).map(line => {
        const match = /^(DIRECT|PROXY)\s+(=?)([^\s]+)$/i.exec(line);
        if (!match) throw new Error("Проверьте правило: " + line);
        const action = match[1].toUpperCase();
        if (match[3] === "*" && (action !== "PROXY" || match[2])) {
          throw new Error("Для всех интернет-доменов используйте PROXY *");
        }
        return {action, suffix: !match[2], domain: match[3]};
      });
    } catch (error) {
      return message(error.message);
    }
    const device = {
      name: element("name").value, ip: element("ip").value.trim(), mac: element("mac").value,
      mode: element("mode").value, inherit: element("inherit").checked, rules
    };
    const profiles = state.devices.filter(row => row.ip !== editing.ip);
    change("/api/devices", {revision: editing.revision, devices: [...profiles, device]});
  };
  element("mode").onchange = () => { element("custom").hidden = element("mode").value !== "CUSTOM"; };
  element("copy").onchange = () => {
    const profile = state.devices.find(device => device.ip === element("copy").value);
    if (!profile) return;
    element("rules").value = ruleText(profile.rules);
    element("inherit").checked = profile.inherit;
  };
  element("cancel").onclick = closeEditor;
  element("delete").onclick = () => change("/api/devices", {
    revision: editing.revision, devices: state.devices.filter(row => row.ip !== editing.ip)
  });
  element("rollback").onclick = () => change("/api/devices/rollback", {revision: state.revision});
  element("refresh").onclick = () => refresh();
  element("new").onclick = () => { if (state) openEditor(); };
  element("search").oninput = () => { if (state) render(); };
  element("filter").onchange = () => { if (state) render(); };
  refresh();
})();
