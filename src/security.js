export function applySecurityHeaders(res) {
// чтобы бразуер не изменял указанные типы файлов
  res.setHeader("X-Content-Type-Options", "nosniff");
// запрещает отображать страницу внутри фрейма, чтобы защитить от кликджекинга 
  res.setHeader("X-Frame-Options", "DENY");
//   запрещают кэширование
  res.setHeader("Cache-Control", "no-store, max-age=0");
  res.setHeader("Pragma", "no-cache");
}

export function applyCors(req, res, trustedOrigins) {
  const origin = req.headers.origin;
  if (!origin) return;

  if (trustedOrigins.includes(origin)) {
    // разрешаем доступ
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    // открываем доступ к методам
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
    // открываем доступ к заголовкам
    res.setHeader("Access-Control-Allow-Headers", "Content-Type,X-Request-Id");
  }
}

export function createRateLimiter({ readPerMinute, writePerMinute }) {
  const store = new Map();
// получение айпи из запроса
  function keyFromReq(req) {
    const ip = req.socket.remoteAddress ?? "unknown";
    return ip;
  }
// берем пользователя из спика по айпи
// каждую минуту обнуляем счетчик
  function bucket(k) {
    const now = Date.now();
    const win = 60_000;
    const item = store.get(k) ?? { resetAt: now + win, read: 0, write: 0 };
    if (now > item.resetAt) {
      item.resetAt = now + win;
      item.read = 0;
      item.write = 0;
    }
    store.set(k, item);
    return item;
  }

  return {
    allow(req) {
    // получаем пользователя по айпи
      const k = keyFromReq(req);
      const b = bucket(k);
    // получаем параметры запроса 
      const method = req.method ?? "GET";
      const url = req.url ?? "/";
    // определяем тип запроса
      const isWrite = method === "POST" && url.startsWith("/api/items");
      const isRead = method === "GET" && url.startsWith("/api/");
    // определяем разрешать или нет
      if (isWrite) {
        b.write += 1;
        return b.write <= writePerMinute;
      }
      if (isRead) {
        b.read += 1;
        return b.read <= readPerMinute;
      }
      return true;
    }
  };
}
