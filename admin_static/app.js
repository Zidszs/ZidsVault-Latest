const flashEl = document.getElementById("flash");

function flash(message, kind) {
  flashEl.hidden = !message;
  flashEl.textContent = message || "";
  flashEl.className = "flash" + (kind ? " " + kind : "");
}

async function api(path, options) {
  const opts = options || {};
  const headers = Object.assign({ Accept: "application/json" }, opts.headers || {});
  const method = String(opts.method || "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD" && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  if (method !== "GET" && method !== "HEAD" && !headers["X-ZidsVault"]) {
    headers["X-ZidsVault"] = "1";
  }
  const token = sessionStorage.getItem("zidsvault-admin-token");
  if (token) {
    headers.Authorization = "Bearer " + token;
  }
  const resp = await fetch(path, Object.assign({}, opts, { headers }));
  if (resp.status === 401) {
    const entered = window.prompt("JWT OIDC da gestão:");
    if (entered) {
      sessionStorage.setItem("zidsvault-admin-token", entered.trim());
      return api(path, options);
    }
  }
  let data = {};
  try {
    data = await resp.json();
  } catch (_err) {
    data = { ok: false, error: "Resposta inválida." };
  }
  if (!resp.ok || data.ok === false) {
    throw new Error(data.error || ("HTTP " + resp.status));
  }
  return data;
}

function pill(ok, yes, no) {
  return '<span class="' + (ok ? "ok" : "bad") + '">' + (ok ? yes : no) + "</span>";
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function scopeLabel(name) {
  return "<code class='escopo'>" + escapeHtml(name) + "</code>";
}

function healthText(block) {
  if (!block) return "sem dados";
  if (!block.reachable) return "indisponível";
  const body = block.body || {};
  if (body.status) return String(body.status);
  if (body.ok === true) return "ok";
  return "alcançável";
}

function fillSelect(select, domains) {
  const multiple = !!select.multiple;
  const current = multiple
    ? Array.from(select.selectedOptions).map(function (opt) { return opt.value; })
    : select.value;
  select.innerHTML = "";
  if (!domains.length) {
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = "Nenhum domínio criado";
    select.appendChild(opt);
    return;
  }
  domains.forEach(function (d) {
    const opt = document.createElement("option");
    opt.value = d.name;
    opt.textContent = d.name;
    opt.label = d.name;
    select.appendChild(opt);
  });
  if (multiple) {
    Array.from(select.options).forEach(function (opt) {
      opt.selected = current.indexOf(opt.value) !== -1;
    });
    return;
  }
  if (domains.some(function (d) { return d.name === current; })) {
    select.value = current;
  }
}

function renderStatus(status) {
  const bind = status.bind || {};
  document.getElementById("url-publica").textContent = "URL pública: " + (bind.public_url || "—");
  document.getElementById("bind-info").textContent =
    bind.host && bind.port ? "Bind: " + bind.host + ":" + bind.port : "";
  document.getElementById("aviso-rede").hidden = !!bind.loopback;

  const mcp = status.mcp || {};
  const gate = status.public_gate || {};
  const mcpBody = mcp.body || {};
  const mcpDomains = mcpBody.domains_count ?? "—";
  const published = ((status.public.allowed_domains || []).map(String).join(", ") || "nenhum");
  const cards = [
    {
      title: "MCP principal",
      html:
        "<p>" + pill(mcp.reachable, "no ar", "fora") + " · " + escapeHtml(healthText(mcp)) + "</p>" +
        "<p>auth: " + escapeHtml(mcpBody.auth_mode || "—") + "</p>" +
        "<p>backend: " + escapeHtml(mcpBody.storage_backend || "—") + "</p>" +
        "<p>domínios: " + escapeHtml(mcpDomains) + "</p>",
    },
    {
      title: "Gate público",
      html: "<p>" + pill(gate.reachable, "no ar", "fora") + " · " + escapeHtml(healthText(gate)) + "</p>",
    },
    {
      title: "Vault",
      html:
        "<p>" + pill(status.vault.dominios_dir, "Dominios/ ok", "Dominios/ ausente") + "</p>" +
        "<p>domínios: " + escapeHtml(status.vault.domains_count) + "</p>" +
        "<p>_template: " + (status.vault.template_present ? "presente" : "ausente") + "</p>",
    },
    {
      title: "Escrita",
      html:
        "<p>" + pill(!status.write.fail_closed, "liberável", "fail-closed") + "</p>" +
        "<p>kill switch: " + (status.write.kill_switch ? "ligado" : "desligado") + "</p>" +
        "<p>tokens: " + escapeHtml(status.write.token_count) + "</p>" +
        (status.write.enabled === false
          ? "<p>" + escapeHtml(status.write.reason || "Escrita MCP desligada.") + "</p>"
          : ""),
    },
    {
      title: "Allowlist pública",
      html:
        "<p>" + pill(!status.public.fail_closed, "com domínio publicado", "fail-closed") + "</p>" +
        "<p>kill switch: " + (status.public.kill_switch ? "ligado" : "desligado") + "</p>" +
        "<p>publicados: " + escapeHtml(published) + "</p>",
    },
  ];
  document.getElementById("cards-status").innerHTML = cards
    .map(function (c) {
      return '<article class="card"><h3>' + c.title + "</h3>" + c.html + "</article>";
    })
    .join("");
}

function renderDomains(domains) {
  fillSelect(document.getElementById("write-domain"), domains);
  fillSelect(document.getElementById("allowed-domain"), domains);
  fillSelect(document.getElementById("public-domain"), domains);
  fillSelect(document.getElementById("api-key-scopes"), domains);
  if (!domains.length) {
    document.getElementById("lista-dominios").innerHTML =
      "<p class='ajuda'>Nenhum domínio criado. O health continua ok; as rotas MCP exigem uma pasta copiada de _template.</p>";
    return;
  }
  const rows = domains
    .map(function (d) {
      return (
        "<tr><td><button type='button' data-domain='" +
        escapeHtml(d.name) +
        "' class='link-dominio' title='" +
        escapeHtml(d.name) +
        "'>" +
        scopeLabel(d.name) +
        "</button></td><td>" +
        (d.has_domain_md ? "sim" : "não") +
        "</td><td>" +
        (d.has_contextos ? "sim" : "não") +
        "</td><td>" +
        (d.has_conhecimento ? "sim" : "não") +
        "</td></tr>"
      );
    })
    .join("");
  document.getElementById("lista-dominios").innerHTML =
    "<table><thead><tr><th>Domínio</th><th>DOMAIN.md</th><th>Contextos/</th><th>Conhecimento/</th></tr></thead><tbody>" +
    rows +
    "</tbody></table>";
}

function renderMetrics(payload) {
  const overview = payload.overview || {};
  const cards = [
    { title: "Pedidos totais", html: "<p>" + escapeHtml(overview.total_requests ?? 0) + "</p>" },
    { title: "Últimas 24h", html: "<p>" + escapeHtml(overview.recent_requests ?? 0) + "</p>" },
    {
      title: "Latência",
      html:
        "<p>p50: " + escapeHtml(overview.p50_latency_ms ?? "—") + " ms</p>" +
        "<p>p95: " + escapeHtml(overview.p95_latency_ms ?? "—") + " ms</p>",
    },
    {
      title: "Bloqueios",
      html:
        "<p>401: " + escapeHtml(overview.blocked_401 ?? 0) + "</p>" +
        "<p>403: " + escapeHtml(overview.blocked_403 ?? 0) + "</p>" +
        "<p>429: " + escapeHtml(overview.blocked_429 ?? 0) + "</p>" +
        "<p>taxa: " + escapeHtml(overview.error_rate ?? 0) + "</p>",
    },
    { title: "Chaves ativas", html: "<p>" + escapeHtml(overview.active_keys ?? 0) + "</p>" },
  ];
  document.getElementById("cards-metricas").innerHTML = cards
    .map(function (c) {
      return '<article class="card"><h3>' + c.title + "</h3>" + c.html + "</article>";
    })
    .join("");
  const ranking = payload.top_domains || [];
  if (!ranking.length) {
    document.getElementById("ranking-dominios").innerHTML = "<p class='ajuda'>Nenhum domínio acessado ainda.</p>";
  } else {
    document.getElementById("ranking-dominios").innerHTML =
      "<table><thead><tr><th>Domínio</th><th>Pedidos</th></tr></thead><tbody>" +
      ranking
        .map(function (item) {
          return "<tr><td>" + scopeLabel(item.domain) + "</td><td>" + escapeHtml(item.requests) + "</td></tr>";
        })
        .join("") +
      "</tbody></table>";
  }
  const recent = payload.recent_activity || [];
  if (!recent.length) {
    document.getElementById("atividade-recente").innerHTML = "<p class='ajuda'>Nenhuma chamada registrada.</p>";
    return;
  }
  document.getElementById("atividade-recente").innerHTML =
    "<table><thead><tr><th>Quando</th><th>Operação</th><th>Domínio</th><th>Chave</th><th>Status</th><th>ms</th></tr></thead><tbody>" +
    recent
      .map(function (item) {
        return (
          "<tr><td>" + escapeHtml(item.ts || "—") +
          "</td><td>" + escapeHtml(item.tool || "—") +
          "</td><td>" + (item.domain ? scopeLabel(item.domain) : "—") +
          "</td><td>" + escapeHtml(item.key_id || "—") +
          "</td><td>" + escapeHtml(item.status ?? "—") +
          "</td><td>" + escapeHtml(item.latency_ms ?? "—") +
          "</td></tr>"
        );
      })
      .join("") +
    "</tbody></table>";
}

function renderApiKeys(payload) {
  const keys = payload.keys || [];
  if (!keys.length) {
    document.getElementById("lista-api-keys").innerHTML = "<p class='ajuda'>Nenhuma chave de grupo de escopo.</p>";
    return;
  }
  const rows = keys
    .map(function (item) {
      const estado = item.revoked_at ? "revogada" : "ativa";
      const acoes = item.revoked_at
        ? "<button type='button' data-delete-key='" + escapeHtml(item.id) + "'>Remover</button>"
        : "<button type='button' data-rotate-key='" + escapeHtml(item.id) + "'>Rotacionar</button> " +
          "<button type='button' data-revoke-key='" + escapeHtml(item.id) + "'>Revogar</button> " +
          "<button type='button' data-delete-key='" + escapeHtml(item.id) + "'>Remover</button>";
      return (
        "<tr><td>" + escapeHtml(item.id) +
        "</td><td>" + escapeHtml(item.name || "—") +
        "</td><td>" + (item.allowed_domains || item.scopes || []).map(scopeLabel).join(", ") +
        "</td><td>" + estado +
        "</td><td>" + escapeHtml(item.last_used_at || "—") +
        "</td><td>" + escapeHtml(item.total_requests ?? 0) +
        "</td><td>" + escapeHtml(item.errors ?? 0) +
        "</td><td>" + acoes +
        "</td></tr>"
      );
    })
    .join("");
  document.getElementById("lista-api-keys").innerHTML =
    "<table><thead><tr><th>Id</th><th>Nome</th><th>Domínios permitidos</th><th>Estado</th><th>Último uso</th><th>Chamadas</th><th>Erros</th><th></th></tr></thead><tbody>" +
    rows +
    "</tbody></table>";
}

function setWriteControlsEnabled(enabled) {
  const disabled = !enabled;
  document.getElementById("btn-write-kill").disabled = disabled;
  document.getElementById("form-write-token").querySelectorAll("input, select, button").forEach(function (el) {
    el.disabled = disabled;
  });
  document.getElementById("aviso-escrita-postgres").hidden = enabled;
}

function renderWrite(payload) {
  const write = payload.write || {};
  const enabled = write.enabled !== false;
  setWriteControlsEnabled(enabled);
  const tokens = payload.tokens || [];
  if (!enabled) {
    document.getElementById("lista-write").innerHTML =
      "<p class='ajuda'>" + escapeHtml(write.reason || "Escrita MCP desligada.") + "</p>";
    return;
  }
  if (!tokens.length) {
    document.getElementById("lista-write").innerHTML = "<p class='ajuda'>Nenhum token de escrita.</p>";
    return;
  }
  const rows = tokens
    .map(function (t) {
      const estado = t.revoked_at ? "revogado" : "ativo";
      const acao = t.revoked_at
        ? ""
        : "<button type='button' data-revoke-write='" + t.id + "'>Revogar</button>";
      return (
        "<tr><td>" +
        t.id +
        "</td><td>" +
        scopeLabel(t.domain) +
        "</td><td>" +
        (t.expires_at || "—") +
        "</td><td>" +
        estado +
        "</td><td>" +
        acao +
        "</td></tr>"
      );
    })
    .join("");
  document.getElementById("lista-write").innerHTML =
    "<table><thead><tr><th>Id</th><th>Domínio</th><th>Expira</th><th>Estado</th><th></th></tr></thead><tbody>" +
    rows +
    "</tbody></table>";
}

function renderPublic(payload) {
  const pub = payload.public || {};
  const allowed = pub.allowed_domains || [];
  if (!allowed.length) {
    document.getElementById("lista-allowed").innerHTML = "<p class='ajuda'>Nenhum domínio na allowlist.</p>";
  } else {
    document.getElementById("lista-allowed").innerHTML =
      "<table><thead><tr><th>Domínio publicado</th><th></th></tr></thead><tbody>" +
      allowed
        .map(function (name) {
          return (
            "<tr><td>" +
            scopeLabel(name) +
            "</td><td><button type='button' data-unallow='" +
            escapeHtml(name) +
            "'>Remover</button></td></tr>"
          );
        })
        .join("") +
      "</tbody></table>";
  }
  const tokens = payload.tokens || [];
  if (!tokens.length) {
    document.getElementById("lista-public-tokens").innerHTML = "<p class='ajuda'>Nenhum token público.</p>";
    return;
  }
  document.getElementById("lista-public-tokens").innerHTML =
    "<table><thead><tr><th>Id</th><th>Domínios</th><th>Expira</th><th>Estado</th><th></th></tr></thead><tbody>" +
    tokens
      .map(function (t) {
        const estado = t.revoked_at ? "revogado" : "ativo";
        const acao = t.revoked_at
          ? ""
          : "<button type='button' data-revoke-public='" + t.id + "'>Revogar</button>";
        return (
          "<tr><td>" +
          t.id +
          "</td><td>" +
          (t.domains || []).map(scopeLabel).join(", ") +
          "</td><td>" +
          (t.expires_at || "—") +
          "</td><td>" +
          estado +
          "</td><td>" +
          acao +
          "</td></tr>"
        );
      })
      .join("") +
    "</tbody></table>";
}

async function refresh() {
  const status = await api("/api/status");
  renderStatus(status);
  const domains = await api("/api/domains");
  renderDomains(domains.domains || []);
  renderMetrics(await api("/api/metrics"));
  renderApiKeys(await api("/api/keys"));
  renderWrite(await api("/api/write"));
  renderPublic(await api("/api/public"));
}

document.getElementById("btn-atualizar").addEventListener("click", function () {
  refresh().then(function () { flash("Status atualizado.", "ok"); }).catch(function (err) { flash(err.message, "erro"); });
});

document.getElementById("form-dominio").addEventListener("submit", function (ev) {
  ev.preventDefault();
  const name = document.getElementById("nome-dominio").value.trim();
  api("/api/domains", { method: "POST", body: JSON.stringify({ name: name }) })
    .then(function () {
      document.getElementById("nome-dominio").value = "";
      flash("Domínio " + name + " criado a partir de _template.", "ok");
      return refresh();
    })
    .catch(function (err) { flash(err.message, "erro"); });
});

document.getElementById("lista-dominios").addEventListener("click", function (ev) {
  const btn = ev.target.closest("[data-domain]");
  if (!btn) return;
  api("/api/domains/" + encodeURIComponent(btn.getAttribute("data-domain")))
    .then(function (data) {
      const d = data.domain;
      const box = document.getElementById("detalhe-dominio");
      box.hidden = false;
      box.innerHTML =
        "<h3>Domínio " + scopeLabel(d.name) + "</h3><pre>" +
        escapeHtml(d.domain_md || "(DOMAIN.md ausente)") +
        "</pre><p>Notas: " +
        ((d.notes || []).map(escapeHtml).join(", ") || "nenhuma") +
        "</p>";
    })
    .catch(function (err) { flash(err.message, "erro"); });
});

document.getElementById("form-api-key").addEventListener("submit", function (ev) {
  ev.preventDefault();
  const select = document.getElementById("api-key-scopes");
  const scopes = Array.from(select.selectedOptions).map(function (opt) { return opt.value; }).filter(Boolean);
  const name = document.getElementById("api-key-name").value.trim();
  api("/api/keys", { method: "POST", body: JSON.stringify({ name: name, scopes: scopes }) })
    .then(function (data) {
      const box = document.getElementById("api-key-bearer");
      box.hidden = false;
      box.textContent = data.aviso + "\nBearer: " + data.bearer;
      flash("Chave de grupo de escopo emitida.", "ok");
      return refresh();
    })
    .catch(function (err) { flash(err.message, "erro"); });
});

document.getElementById("lista-api-keys").addEventListener("click", function (ev) {
  const rotate = ev.target.closest("[data-rotate-key]");
  const revoke = ev.target.closest("[data-revoke-key]");
  const remove = ev.target.closest("[data-delete-key]");
  if (rotate) {
    api("/api/keys/" + encodeURIComponent(rotate.getAttribute("data-rotate-key")) + "/rotate", {
      method: "POST",
      body: "{}",
    })
      .then(function (data) {
        const box = document.getElementById("api-key-bearer");
        box.hidden = false;
        box.textContent = data.aviso + "\nBearer: " + data.bearer;
        flash("Chave rotacionada.", "ok");
        return refresh();
      })
      .catch(function (err) { flash(err.message, "erro"); });
    return;
  }
  if (revoke) {
    api("/api/keys/" + encodeURIComponent(revoke.getAttribute("data-revoke-key")) + "/revoke", {
      method: "POST",
      body: "{}",
    })
      .then(function () {
        document.getElementById("api-key-bearer").hidden = true;
        flash("Chave revogada.", "ok");
        return refresh();
      })
      .catch(function (err) { flash(err.message, "erro"); });
    return;
  }
  if (remove) {
    api("/api/keys/" + encodeURIComponent(remove.getAttribute("data-delete-key")), { method: "DELETE" })
      .then(function () {
        document.getElementById("api-key-bearer").hidden = true;
        flash("Chave removida.", "ok");
        return refresh();
      })
      .catch(function (err) { flash(err.message, "erro"); });
  }
});

document.getElementById("btn-runtime").addEventListener("click", function () {
  api("/api/runtime/init", { method: "POST", body: "{}" })
    .then(function (data) {
      flash(data.created.length ? "Runtime vazio criado." : "JSON de runtime já existiam.", "ok");
      return refresh();
    })
    .catch(function (err) { flash(err.message, "erro"); });
});

document.getElementById("btn-write-kill").addEventListener("click", function () {
  if (this.disabled) return;
  api("/api/status")
    .then(function (status) {
      if (status.write && status.write.enabled === false) {
        throw new Error(status.write.reason || "Escrita MCP desligada.");
      }
      return api("/api/write/kill", {
        method: "POST",
        body: JSON.stringify({ kill_switch: !status.write.kill_switch }),
      });
    })
    .then(function () { flash("Kill switch de escrita atualizado.", "ok"); return refresh(); })
    .catch(function (err) { flash(err.message, "erro"); });
});

document.getElementById("form-write-token").addEventListener("submit", function (ev) {
  ev.preventDefault();
  if (document.getElementById("btn-write-kill").disabled) {
    flash("Escrita MCP desligada.", "erro");
    return;
  }
  const domain = document.getElementById("write-domain").value;
  const days = Number(document.getElementById("write-days").value || 30);
  api("/api/write/tokens", { method: "POST", body: JSON.stringify({ domain: domain, days: days }) })
    .then(function (data) {
      const box = document.getElementById("write-bearer");
      box.hidden = false;
      box.textContent = data.aviso + "\nBearer: " + data.bearer;
      flash("Token de escrita emitido.", "ok");
      return refresh();
    })
    .catch(function (err) { flash(err.message, "erro"); });
});

document.getElementById("lista-write").addEventListener("click", function (ev) {
  const btn = ev.target.closest("[data-revoke-write]");
  if (!btn || document.getElementById("btn-write-kill").disabled) return;
  api("/api/write/tokens/" + encodeURIComponent(btn.getAttribute("data-revoke-write")) + "/revoke", {
    method: "POST",
    body: "{}",
  })
    .then(function () { flash("Token de escrita revogado.", "ok"); return refresh(); })
    .catch(function (err) { flash(err.message, "erro"); });
});

document.getElementById("btn-public-kill").addEventListener("click", function () {
  api("/api/status")
    .then(function (status) {
      return api("/api/public/kill", {
        method: "POST",
        body: JSON.stringify({ kill_switch: !status.public.kill_switch }),
      });
    })
    .then(function () { flash("Kill switch público atualizado.", "ok"); return refresh(); })
    .catch(function (err) { flash(err.message, "erro"); });
});

document.getElementById("form-allowed").addEventListener("submit", function (ev) {
  ev.preventDefault();
  const domain = document.getElementById("allowed-domain").value;
  api("/api/public/allowed", { method: "POST", body: JSON.stringify({ domain: domain }) })
    .then(function () { flash("Domínio incluído na allowlist.", "ok"); return refresh(); })
    .catch(function (err) { flash(err.message, "erro"); });
});

document.getElementById("lista-allowed").addEventListener("click", function (ev) {
  const btn = ev.target.closest("[data-unallow]");
  if (!btn) return;
  api("/api/public/allowed/" + encodeURIComponent(btn.getAttribute("data-unallow")), { method: "DELETE" })
    .then(function () { flash("Domínio removido da allowlist.", "ok"); return refresh(); })
    .catch(function (err) { flash(err.message, "erro"); });
});

document.getElementById("form-public-token").addEventListener("submit", function (ev) {
  ev.preventDefault();
  const domain = document.getElementById("public-domain").value;
  const days = Number(document.getElementById("public-days").value || 90);
  api("/api/public/tokens", { method: "POST", body: JSON.stringify({ domains: [domain], days: days }) })
    .then(function (data) {
      const box = document.getElementById("public-bearer");
      box.hidden = false;
      box.textContent = data.aviso + "\nBearer: " + data.bearer;
      flash("Token público emitido.", "ok");
      return refresh();
    })
    .catch(function (err) { flash(err.message, "erro"); });
});

document.getElementById("lista-public-tokens").addEventListener("click", function (ev) {
  const btn = ev.target.closest("[data-revoke-public]");
  if (!btn) return;
  api("/api/public/tokens/" + encodeURIComponent(btn.getAttribute("data-revoke-public")) + "/revoke", {
    method: "POST",
    body: "{}",
  })
    .then(function () { flash("Token público revogado.", "ok"); return refresh(); })
    .catch(function (err) { flash(err.message, "erro"); });
});

refresh().catch(function (err) { flash(err.message, "erro"); });
