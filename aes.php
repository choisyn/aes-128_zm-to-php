<?php
/**
 * AES-128-CBC 互通加解密
 * 密文格式：base64( IV(16B) + rawCipher )
 */
class AesLua
{
    const METHOD = 'aes-128-cbc';

    /** 加密：返回 base64 字符串，可直接给 Lua 解密 */
    public static function encrypt(string $plainText, string $key): string
    {
        $iv = openssl_random_pseudo_bytes(16);
        $raw = openssl_encrypt($plainText, self::METHOD, $key, OPENSSL_RAW_DATA, $iv);
        return base64_encode($iv . $raw);
    }

    /** 解密：接受 base64 字符串（来自 Lua 或 PHP） */
    public static function decrypt(string $b64, string $key): string
    {
        $bin = base64_decode($b64);
        if (strlen($bin) < 16) throw new Exception('bad cipher');
        $iv    = substr($bin, 0, 16);
        $raw   = substr($bin, 16);
        return openssl_decrypt($raw, self::METHOD, $key, OPENSSL_RAW_DATA, $iv);
    }
}

/* ---------- 自测 ---------- */
$key = '1234567890abcdef';          // 16 字节
$txt = 'hello 世界';

$c = AesLua::encrypt($txt, $key);
echo "php encrypt = $c\n";

$p = AesLua::decrypt($c, $key);
echo "php decrypt = $p\n";