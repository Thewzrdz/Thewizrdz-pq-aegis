# Test fixture for aegis scan.
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, ec

key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
ec_key = ec.generate_private_key(ec.SECP384R1())
digest = hashlib.sha1(b"data").hexdigest()
other = hashlib.new("md5")
