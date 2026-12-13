#!/usr/bin / env node

const http = require('http');
const fs = require('fs');
const axios = require('axios');
const net = require('net');
const path = require('path');
const { Buffer } = require('buffer');
const { WebSocket, createWebSocketStream } = require('ws');

const UUID = process.env.UUID || '3f5b6bf1-0b93-42fa-8a76-21686c0ddaea';
const DOMAIN = process.env.DOMAIN || 'xxx.com';
const WSPATH = (process.env.WSPATH || UUID.slice(0, 8)).replace(/^\/+|\/+$/g, '');
const SUB_PATH = (process.env.SUB_PATH || 'sub');
const NAME = process.env.NAME || 'vless';
const PORT = Number(process.env.PORT || 3000);

if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(UUID)) {
  throw new Error('UUID 格式无效');
}
if (!WSPATH || WSPATH.includes('/') || !SUB_PATH || SUB_PATH.includes('/')) {
  throw new Error('WSPATH 和 SUB_PATH 必须是单个路径片段');
}
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
  throw new Error('PORT 必须是 1 到 65535 之间的整数');
}

let uuid = UUID.replace(/-/g, '');
let CurrentDomain = DOMAIN;
let Tls = 'tls';
let CurrentPort = 443;
let ISP = '';

const BLOCKED_DOMAINS = [
  'speedtest.net', 'fast.com', 'speedtest.cn',
  'speed.cloudflare.com', 'speedof.me',
  'testmy.net', 'bandwidth.place', 'speed.io',
  'librespeed.org', 'speedcheck.org'
];

// 屏蔽测速域名
function isBlockedDomain(host) {
  if (!host) return false;
  const hostLower = host.toLowerCase();

  return BLOCKED_DOMAINS.some(blocked =>
    hostLower === blocked || hostLower.endsWith('.' + blocked)
  );
}

// 获取 ISP 信息
async function getisp() {
  try {
    const res = await axios.get('https://api.ip.sb/geoip', {
      headers: { 'User-Agent': 'Mozilla/5.0' },
      timeout: 3000
    });

    const data = res.data;
    ISP = `${data.country_code}-${data.isp}`.replace(/ /g, '_');
  } catch (e) {
    try {
      const res2 = await axios.get('http://ip-api.com/json', {
        headers: { 'User-Agent': 'Mozilla/5.0' },
        timeout: 3000
      });

      const data2 = res2.data;
      ISP = `${data2.countryCode}-${data2.org}`.replace(/ /g, '_');
    } catch (e2) {
      ISP = 'Unknown';
    }
  }
}

// 获取 IP 和 TLS 配置
async function getip() {
  if (!DOMAIN || DOMAIN === 'your-domain.com') {
    try {
      const res = await axios.get('https://api-ipv4.ip.sb/ip', {
        timeout: 5000
      });

      const ip = res.data.trim();
      CurrentDomain = ip;
      Tls = 'none';
      CurrentPort = PORT;
    } catch (e) {
      console.error('Failed to get IP', e.message);
      CurrentDomain = 'cahnge-your-domain.com';
      Tls = 'tls';
      CurrentPort = 443;
    }
  } else {
    CurrentDomain = DOMAIN;
    Tls = 'tls';
    CurrentPort = 443;
  }
}

// HTTP 服务
const httpServer = http.createServer(async (req, res) => {
  const pathname = new URL(req.url || '/', 'http://localhost').pathname;

  if (pathname === '/') {
    const filePath = path.join(__dirname, 'index.html');

    fs.readFile(filePath, 'utf8', (err, content) => {
      if (err) {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('Hello world!');
        return;
      }

      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(content);
    });

    return;
  }

  if (pathname === `/${SUB_PATH}`) {
    await getisp();
    await getip();

    const namePart = NAME ? `${NAME}-${ISP}` : ISP;
    const tlsParam = Tls === 'tls' ? 'tls' : 'none';

    const vlsURL =
      `vless://${UUID}@${CurrentDomain}:${CurrentPort}` +
      `?encryption=none&security=${tlsParam}` +
      `&sni=${CurrentDomain}&fp=chrome` +
      `&type=ws&host=${CurrentDomain}` +
      `&path=%2F${WSPATH}#${namePart}`;

    const base64Content = Buffer.from(vlsURL).toString('base64');

    res.writeHead(200, {
      'Content-Type': 'text/plain'
    });

    res.end(base64Content + '\n');
    return;
  }

  res.writeHead(404, {
    'Content-Type': 'text/plain'
  });
  res.end('Not Found\n');
});

// DNS over HTTPS
function resolveHost(host) {
  return new Promise((resolve, reject) => {
    if (/^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/.test(host)) {
      resolve(host);
      return;
    }

    const dnsQuery =
      `https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`;

    axios.get(dnsQuery, {
      timeout: 5000,
      headers: {
        'Accept': 'application/dns-json'
      }
    }).then(response => {
      const answer = response.data?.Answer?.find(
        record => record.type === 1
      );

      if (response.data?.Status === 0 && answer?.data) {
        resolve(answer.data);
      } else {
        reject(new Error(`DNS lookup failed for ${host}`));
      }
    }).catch(reject);
  });
}

// VLESS 连接处理
function handleVlsConnection(ws, msg) {
  try {
    if (!Buffer.isBuffer(msg) || msg.length < 24) {
      return false;
    }

    const version = msg[0];
    const id = msg.subarray(1, 17);

    if (!id.every((value, index) =>
      value === parseInt(uuid.slice(index * 2, index * 2 + 2), 16)
    )) {
      return false;
    }

    // 跳过 VLESS 附加数据
    let offset = 18 + msg[17];

    if (offset + 4 > msg.length) {
      return false;
    }

    const command = msg[offset++];

    // 仅支持 TCP
    if (command !== 0x01) {
      return false;
    }

    const port = msg.readUInt16BE(offset);
    offset += 2;

    const addressType = msg[offset++];
    let host;

    // IPv4
    if (addressType === 0x01) {
      if (offset + 4 > msg.length) return false;

      host = Array.from(
        msg.subarray(offset, offset + 4)
      ).join('.');

      offset += 4;
    }

    // 域名
    else if (addressType === 0x02) {
      if (offset >= msg.length) return false;

      const hostLength = msg[offset++];

      if (
        hostLength === 0 ||
        offset + hostLength > msg.length
      ) {
        return false;
      }

      host = msg.subarray(
        offset,
        offset + hostLength
      ).toString('utf8');

      offset += hostLength;
    }

    // IPv6
    else if (addressType === 0x03) {
      if (offset + 16 > msg.length) return false;

      const groups = [];

      for (let index = 0; index < 16; index += 2) {
        groups.push(
          msg.readUInt16BE(offset + index).toString(16)
        );
      }

      host = groups.join(':');
      offset += 16;
    } else {
      return false;
    }

    if (!host || port === 0 || isBlockedDomain(host)) {
      ws.close();
      return false;
    }

    ws.send(Buffer.from([version, 0]));

    const duplex = createWebSocketStream(ws);

    const connect = targetHost => {
      const socket = net.connect(
        { host: targetHost, port },
        function () {
          if (offset < msg.length) {
            this.write(msg.subarray(offset));
          }

          duplex
            .on('error', () => { })
            .pipe(this)
            .on('error', () => { })
            .pipe(duplex);
        }
      );

      socket.on('error', () => { });
    };

    resolveHost(host)
      .then(connect)
      .catch(() => connect(host));

    return true;
  } catch (error) {
    return false;
  }
}

// WebSocket 服务
const wss = new WebSocket.Server({
  server: httpServer
});

wss.on('connection', (ws, req) => {
  const pathname = new URL(
    req.url || '/',
    'http://localhost'
  ).pathname;

  const expectedPath = `/${WSPATH}`;

  if (pathname !== expectedPath) {
    ws.close();
    return;
  }

  ws.once('message', msg => {
    // 只接受 VLESS 协议
    if (msg.length < 18 || msg[0] !== 0) {
      ws.close();
      return;
    }

    const id = msg.slice(1, 17);

    const isVless = id.every((value, index) =>
      value === parseInt(
        uuid.slice(index * 2, index * 2 + 2),
        16
      )
    );

    if (!isVless || !handleVlsConnection(ws, msg)) {
      ws.close();
    }
  }).on('error', () => { });
});

// 启动 HTTP 服务
httpServer.listen(PORT, '0.0.0.0', () => {
  console.log(`Server is running on port: ${PORT}`);
});

// HTTP 服务错误处理
httpServer.on('error', error => {
  console.error('Server startup failed:', error.message);
  process.exitCode = 1;
});
