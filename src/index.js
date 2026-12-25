import { hashSecret, verifySecret } from '../functions/api/_crypto.js';

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8' },
  });

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/api/send-otp' && request.method === 'POST') {
      try {
        const { name, phone, password, confirmPassword } = await request.json();
        if (!name || name.trim().length < 2) return json({ error: 'Enter your full name' }, 400);
        if (!/^\d{10}$/.test(phone)) return json({ error: 'Enter a valid 10-digit mobile number' }, 400);
        if (!password || password.length < 6) return json({ error: 'Password must be at least 6 characters' }, 400);
        if (password !== confirmPassword) return json({ error: 'Passwords do not match' }, 400);

        const fullPhone = `+91${phone}`;
        const existing = await env.DB.prepare('SELECT id FROM users WHERE phone = ?').bind(fullPhone).first();
        if (existing) return json({ error: 'This number is already registered. Please Sign in.' }, 409);

        const otp = String(Math.floor(100000 + Math.random() * 900000));
        const otpHash = await hashSecret(otp);
        const passwordHash = await hashSecret(password);
        const expiresAt = Date.now() + 5 * 60 * 1000;

        await env.DB.prepare(
          `INSERT INTO otp_verifications (phone, otp_hash, name, password_hash, expires_at)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(phone) DO UPDATE SET
             otp_hash = excluded.otp_hash,
             name = excluded.name,
             password_hash = excluded.password_hash,
             expires_at = excluded.expires_at`
        ).bind(fullPhone, otpHash, name.trim(), passwordHash, expiresAt).run();

        return json({ ok: true, message: `OTP sent to ${fullPhone}`, devOtp: otp });
      } catch {
        return json({ error: 'Server error sending OTP' }, 500);
      }
    }

    if (url.pathname === '/api/verify-otp' && request.method === 'POST') {
      try {
        const { phone, otp } = await request.json();
        const fullPhone = `+91${phone}`;
        const record = await env.DB.prepare('SELECT * FROM otp_verifications WHERE phone = ?').bind(fullPhone).first();
        if (!record) return json({ error: 'No OTP request found. Please sign up again.' }, 404);
        if (Date.now() > record.expires_at) {
          await env.DB.prepare('DELETE FROM otp_verifications WHERE phone = ?').bind(fullPhone).run();
          return json({ error: 'OTP expired. Please request a new one.' }, 400);
        }

        const valid = await verifySecret(String(otp).trim(), record.otp_hash);
        if (!valid) return json({ error: 'Incorrect OTP' }, 400);

        await env.DB.prepare('INSERT INTO users (name, phone, password_hash, is_verified) VALUES (?, ?, ?, 1)')
          .bind(record.name, fullPhone, record.password_hash).run();
        await env.DB.prepare('DELETE FROM otp_verifications WHERE phone = ?').bind(fullPhone).run();

        return json({ ok: true, message: 'Phone verified! Account created.', name: record.name });
      } catch {
        return json({ error: 'Verification failed' }, 500);
      }
    }

    if (url.pathname === '/api/login' && request.method === 'POST') {
      try {
        const { phone, password } = await request.json();
        if (!/^\d{10}$/.test(phone) || !password) return json({ error: 'Enter valid phone number and password' }, 400);

        const fullPhone = `+91${phone}`;
        const user = await env.DB.prepare('SELECT id, name, phone, password_hash, is_verified FROM users WHERE phone = ?')
          .bind(fullPhone).first();
        if (!user) return json({ error: 'Account not found. Please Sign up.' }, 404);

        const ok = await verifySecret(password, user.password_hash);
        if (!ok) return json({ error: 'Incorrect password' }, 401);

        return json({ ok: true, user: { id: user.id, name: user.name, phone: user.phone } });
      } catch {
        return json({ error: 'Login failed' }, 500);
      }
    }

    return env.ASSETS.fetch(request);
  },
};
