// api/sendPhoto.js
import { createHmac, timingSafeEqual } from 'node:crypto';

// Canal de registros (destino fijo: nunca lo elige quien manda el formulario).
const ID_CANAL = '-1004459106029';
const MAX_BYTES = 12 * 1024 * 1024; // foto de Telegram ≤10 MB + margen del multipart
const MAX_EDAD_INITDATA_SEG = 24 * 60 * 60; // initData de la Mini App: 24 h

// Valida el initData de la Mini App con el BOT_TOKEN (solo servidor).
// Algoritmo oficial de Telegram: secret = HMAC_SHA256("WebAppData", token),
// hash = HMAC_SHA256(secret, data-check-string ordenado sin "hash").
// Devuelve el usuario verificado o null. Nunca registra token ni initData.
function validarInitData(initData, botToken) {
  if (!initData || typeof initData !== 'string') return null;
  let params;
  try { params = new URLSearchParams(initData); } catch (_) { return null; }
  const hash = params.get('hash') || '';
  if (!/^[0-9a-f]{64}$/i.test(hash)) return null;

  const authDate = Number(params.get('auth_date') || 0);
  const ahora = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(authDate) || authDate <= 0) return null;
  if (ahora - authDate > MAX_EDAD_INITDATA_SEG || authDate - ahora > 300) return null;

  const pares = [];
  for (const [clave, valor] of params.entries()) {
    if (clave !== 'hash') pares.push(clave + '=' + valor);
  }
  pares.sort();
  const secreto = createHmac('sha256', 'WebAppData').update(botToken).digest();
  const esperado = createHmac('sha256', secreto).update(pares.join('\n')).digest();
  const recibido = Buffer.from(hash, 'hex');
  if (recibido.length !== esperado.length || !timingSafeEqual(recibido, esperado)) return null;

  try {
    const user = JSON.parse(params.get('user') || 'null');
    if (!user || !Number.isFinite(Number(user.id))) return null;
    return user;
  } catch (_) { return null; }
}

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ ok: false, description: 'Method not allowed' });
  }

  // Vercel guarda el token aquí, no en el código. Es el de @ModelVerificationBot:
  // el mismo que firma el initData de esta WebApp.
  const BOT_TOKEN = String(process.env.BOT_TOKEN || '').trim();
  if (!BOT_TOKEN) {
    return res.status(500).json({ ok: false, description: 'BOT_TOKEN no configurado en Vercel' });
  }

  try {
    const contentType = req.headers['content-type'] || '';
    if (!contentType.toLowerCase().startsWith('multipart/form-data')) {
      return res.status(400).json({ ok: false, description: 'Formato no válido: se esperaba el formulario de registro.' });
    }

    const chunks = [];
    let total = 0;
    for await (const chunk of req) {
      total += chunk.length;
      if (total > MAX_BYTES) {
        return res.status(413).json({ ok: false, description: 'La foto es demasiado grande (máximo 10 MB).' });
      }
      chunks.push(chunk);
    }
    const buffer = Buffer.concat(chunks);

    // Parseamos el multipart para validar identidad y reenviar SOLO foto+caption:
    // antes se reenviaba el cuerpo crudo y cualquiera que conociera la URL podía
    // publicar en el canal (y agregar campos extra como chat_id o parse_mode).
    let form;
    try {
      form = await new Response(buffer, { headers: { 'content-type': contentType } }).formData();
    } catch (_) {
      return res.status(400).json({ ok: false, description: 'No pude leer el formulario. Intenta de nuevo.' });
    }

    const usuario = validarInitData(form.get('initData'), BOT_TOKEN);
    if (!usuario) {
      return res.status(401).json({
        ok: false,
        description: 'No pude verificar tu identidad de Telegram. Abre el registro desde el bot @ModelVerificationBot e inténtalo de nuevo.'
      });
    }

    const foto = form.get('photo');
    if (!foto || typeof foto === 'string' || !foto.size) {
      return res.status(400).json({ ok: false, description: 'Falta la foto de registro.' });
    }
    if (foto.type && !foto.type.startsWith('image/')) {
      return res.status(400).json({ ok: false, description: 'El archivo debe ser una imagen.' });
    }

    // Identidad verificada por servidor: el caption lo escribe el cliente y
    // podría inventar el bloque "Info de quien registró"; esta línea no.
    const verificada = '\n\n🆔 ID verificado Telegram: ' + Number(usuario.id) +
      (usuario.username ? ' (@' + String(usuario.username).replace(/[^A-Za-z0-9_]/g, '') + ')' : '');
    let caption = String(form.get('caption') || '');
    // Telegram corta captions a 1024: recortamos dejando sitio a la línea verificada.
    if (caption.length + verificada.length > 1024) {
      caption = caption.slice(0, 1023 - verificada.length).trimEnd() + '…';
    }
    caption += verificada;

    const salida = new FormData();
    salida.append('chat_id', ID_CANAL);
    salida.append('caption', caption);
    salida.append('photo', foto, foto.name || 'foto.jpg');

    const telegramRes = await fetch('https://api.telegram.org/bot' + BOT_TOKEN + '/sendPhoto', {
      method: 'POST',
      body: salida,
    });

    const data = await telegramRes.json().catch(() => ({ ok: false, description: 'Telegram no respondió.' }));
    return res.status(200).json(data);
  } catch (e) {
    return res.status(500).json({ ok: false, description: 'Error interno al enviar el registro. Intenta de nuevo.' });
  }
}

export const config = {
  api: {
    bodyParser: false, // importante para que llegue la foto
  },
};
