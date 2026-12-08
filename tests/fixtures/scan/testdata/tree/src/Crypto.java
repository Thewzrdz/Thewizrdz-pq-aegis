// Test fixture for aegis scan.
import java.security.KeyPairGenerator;
import javax.crypto.Cipher;

class Crypto {
    void run() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        Cipher d = Cipher.getInstance("DESede/CBC/PKCS5Padding");
    }
}
