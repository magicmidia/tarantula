// Proxy reverso de MESMA ORIGEM para o E2E do terminal (07-T17): é a topologia de produção em miniatura. `/api/v1/terminal/ws` com `Upgrade` vai
// direto ao SERVER (sem passar pelo PHP, que nunca vê o WebSocket); todo o resto vai à WEB. Repassa `Upgrade`, `Connection`, `Origin`, o subprotocolo
// e os quadros sem armazenar. Ferramenta de teste; o equivalente de produção (nginx/HAProxy) está documentado em docs/arquitetura/ond07/07-T17.
import http from 'node:http';
import net from 'node:net';

const PORT = Number(process.env.E2E_PROXY_PORT ?? 18312);
const WEB = Number(process.env.E2E_WEB_PORT ?? 18310);
const SERVER = Number(process.env.E2E_SERVER_PORT ?? 18311);
const WS_PATH = '/api/v1/terminal/ws';

const server = http.createServer((req, res) => {
  const upstream = http.request({ host: '127.0.0.1', port: WEB, method: req.method, path: req.url, headers: req.headers }, (reply) => {
    res.writeHead(reply.statusCode ?? 502, reply.headers);
    reply.pipe(res);
  });
  upstream.on('error', () => { res.statusCode = 502; res.end(); });
  req.pipe(upstream);
});

server.on('upgrade', (req, socket, head) => {
  if ((req.url ?? '').split('?')[0] !== WS_PATH) { socket.destroy(); return; }
  const upstream = net.connect(SERVER, '127.0.0.1', () => {
    let raw = `${req.method} ${req.url} HTTP/1.1\r\n`;
    for (let i = 0; i < req.rawHeaders.length; i += 2) raw += `${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}\r\n`;
    upstream.write(`${raw}\r\n`);
    if (head.length > 0) upstream.write(head);
    socket.pipe(upstream);
    upstream.pipe(socket);
  });
  upstream.on('error', () => socket.destroy());
  socket.on('error', () => upstream.destroy());
});

server.listen(PORT, '127.0.0.1');
