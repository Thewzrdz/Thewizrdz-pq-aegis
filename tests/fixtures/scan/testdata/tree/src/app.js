// Test fixture for aegis scan.
const crypto = require('crypto');
const h = crypto.createHash('md5');
const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const c = crypto.createCipheriv('aes-256-gcm', key, iv);
