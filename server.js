// server.js
import express from "express";
import crypto from "crypto";

const app = express();
app.use(express.json());

// Hybrid Encrypt function
function hybridEncrypt(data, publicKeyPem) {
  const aesKey = crypto.randomBytes(32); // AES-256 key
  const iv = crypto.randomBytes(12);     // 96-bit IV for AES-GCM

  const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
  const plaintext = Buffer.from(JSON.stringify(data), "utf8");
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);

  const tag = cipher.getAuthTag();
  const encryptedPayload = Buffer.concat([encrypted, tag]);

  const encryptedKey = crypto.publicEncrypt(
    {
      key: publicKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    aesKey
  );

  return {
    encryptedPayload: encryptedPayload.toString("base64"),
    encryptedKey: encryptedKey.toString("base64"),
    iv: iv.toString("base64"),
  };
}

// API endpoint
app.post("/encrypt", (req, res) => {
  try {
    const { publicKey, data } = req.body;

    if (!publicKey || !data) {
      return res.status(400).json({ error: "publicKey and data are required" });
    }

    const result = hybridEncrypt(data, publicKey);
    res.json(result);

  } catch (err) {
    console.error("Encryption error:", err);
    res.status(500).json({ error: "Encryption failed", details: err.message });
  }
});

// Start server
const PORT = 3254;
app.listen(PORT, () => {
  console.log(`Encryption API running on http://localhost:${PORT}`);
});
