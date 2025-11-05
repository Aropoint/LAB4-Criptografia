from Crypto.Cipher import AES, DES, DES3
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
import base64

# FUNCIONES

def ajustar_clave(key, tamano_requerido):
    key_bytes = key.encode('utf-8')

    if len(key_bytes) < tamano_requerido:
        bytes_faltantes = tamano_requerido - len(key_bytes)
        print(f"Clave muy corta. Agregando {bytes_faltantes} bytes aleatorios")
        # Se generan bytes aleatorios y se codifican en base64 para que sean legibles
        aleatorios = base64.b64encode(get_random_bytes(bytes_faltantes)).decode('utf-8')
        key += aleatorios[:bytes_faltantes]
    elif len(key_bytes) > tamano_requerido:
        print(f"Clave muy larga. Truncando a {tamano_requerido} bytes")
        key = key[:tamano_requerido]
    else:
        print("La clave tiene la longitud correcta")

    return key.encode('utf-8')


def ajustar_iv(iv, tamano_requerido):
    iv_bytes = iv.encode('utf-8')

    if len(iv_bytes) < tamano_requerido:
        bytes_faltantes = tamano_requerido - len(iv_bytes)
        print(f"IV muy corto. Agregando {bytes_faltantes} bytes aleatorios")

        aleatorios = base64.b64encode(get_random_bytes(bytes_faltantes)).decode('utf-8')
        iv += aleatorios[:bytes_faltantes]
    elif len(iv_bytes) > tamano_requerido:
        print(f"IV muy largo. Truncando a {tamano_requerido} bytes")
        iv = iv[:tamano_requerido]
    else:
        print("El vector IV tiene la longitud correcta")

    return iv.encode('utf-8')

def cifrar(cifrado, texto):
    return cifrado.encrypt(pad(texto, cifrado.block_size))

def descifrar(cifrado, texto):
    return unpad(cifrado.decrypt(texto), cifrado.block_size)

# PROGRAMA PRINCIPAL

print("---- LABORATORIO 4 - CIFRADO SIMÉTRICO ----\n")

# Entrada de datos
texto = input("Ingrese el texto a cifrar: ").encode('utf-8')

key_des = input("\nIngrese la clave para DES: ")
key_des_ajustada = ajustar_clave(key_des, 8)
iv_des = input("Ingrese el IV para DES: ")
iv_des_ajustado = ajustar_iv(iv_des, 8)

key_3des = input("\nIngrese la clave para 3DES: ")
key_3des_ajustada = ajustar_clave(key_3des, 24)
iv_3des = input("Ingrese el IV para 3DES: ")
iv_3des_ajustado = ajustar_iv(iv_3des, 8)

key_aes = input("\nIngrese la clave para AES-256: ")
key_aes_ajustada = ajustar_clave(key_aes, 32)
iv_aes = input("Ingrese el IV para AES-256: ")
iv_aes_ajustado = ajustar_iv(iv_aes, 16)

# Mostrar claves ajustadas
print("\n--- Claves y vectores IV ajustados ---")
print("\nDES Key:", key_des_ajustada)
print("DES IV:", iv_des_ajustado)
print("\n3DES Key:", key_3des_ajustada)
print("3DES IV:", iv_3des_ajustado)
print("\nAES-256 Key:", key_aes_ajustada)
print("AES-256 IV:", iv_aes_ajustado)

# CIFRADO

cifrado_aes = AES.new(key_aes_ajustada, AES.MODE_CBC, iv_aes_ajustado)
cifradotext_aes = cifrar(cifrado_aes, texto)

cifrado_des = DES.new(key_des_ajustada, DES.MODE_CBC, iv_des_ajustado)
cifradotext_des = cifrar(cifrado_des, texto)

cifrado_3des = DES3.new(DES3.adjust_key_parity(key_3des_ajustada), DES3.MODE_CBC, iv_3des_ajustado)
cifradotext_3des = cifrar(cifrado_3des, texto)

print("\n--- Texto cifrado en cada algoritmo (Base64) ---")
print("AES-256:", base64.b64encode(cifradotext_aes).decode())
print("DES:", base64.b64encode(cifradotext_des).decode())
print("3DES:", base64.b64encode(cifradotext_3des).decode())

# DESCIFRADO

descifrado_aes = AES.new(key_aes_ajustada, AES.MODE_CBC, iv_aes_ajustado)
descifradotext_aes = descifrar(descifrado_aes, cifradotext_aes)

descifrado_des = DES.new(key_des_ajustada, DES.MODE_CBC, iv_des_ajustado)
descifradotext_des = descifrar(descifrado_des, cifradotext_des)

descifrado_3des = DES3.new(DES3.adjust_key_parity(key_3des_ajustada), DES3.MODE_CBC, iv_3des_ajustado)
descifradotext_3des = descifrar(descifrado_3des, cifradotext_3des)

print("\n--- Texto descifrado ---")
print("AES-256:", descifradotext_aes.decode())
print("DES:", descifradotext_des.decode())
print("3DES:", descifradotext_3des.decode())