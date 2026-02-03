<?php
/**
 * 完全兼容按键精灵紫猫AES加密插件的PHP实现
 * 基于lua-lockbox库的逻辑
 */

class ZiMaoAESCompat {
    
    /**
     * AES加密（兼容lua-lockbox）
     * @param string $plaintext 明文
     * @param string $key 密钥
     * @param array $options 选项 ['mode'=>'cbc', 'iv'=>'1234567890abcdef']
     * @return string 十六进制格式的密文
     */
    public static function encode($plaintext, $key, $options = []) {
        $mode = isset($options['mode']) ? strtolower($options['mode']) : 'ecb';
        
        // 转换明文为字节数组（UTF-8编码）
        $plainBytes = mb_convert_encoding($plaintext, 'UTF-8');
        
        // 处理密钥 - lua-lockbox风格
        $keyBytes = self::processKeyBytes($key);
        
        if ($mode === 'cbc') {
            $iv = isset($options['iv']) ? $options['iv'] : '1234567890abcdef';
            $ivBytes = substr($iv, 0, 16); // 16字节IV
            
            // 使用Zero Padding（lua-lockbox默认）
            $paddedPlaintext = self::zeroPadding($plainBytes, 16);
            
            $encrypted = openssl_encrypt($paddedPlaintext, 'AES-128-CBC', $keyBytes, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $ivBytes);
        } else {
            // ECB模式
            $paddedPlaintext = self::zeroPadding($plainBytes, 16);
            $encrypted = openssl_encrypt($paddedPlaintext, 'AES-128-ECB', $keyBytes, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING);
        }
        
        if ($encrypted === false) {
            return false;
        }
        
        // 十六进制输出
        return bin2hex($encrypted);
    }
    
    /**
     * AES解密（兼容lua-lockbox）
     * @param string $ciphertext 密文（十六进制格式）
     * @param string $key 密钥
     * @param array $options 选项 ['mode'=>'cbc', 'iv'=>'1234567890abcdef']
     * @return string 解密后的明文
     */
    public static function decode($ciphertext, $key, $options = []) {
        $mode = isset($options['mode']) ? strtolower($options['mode']) : 'ecb';
        
        // 十六进制转二进制
        $encrypted = hex2bin($ciphertext);
        if ($encrypted === false) {
            return false;
        }
        
        // 处理密钥 - lua-lockbox风格
        $keyBytes = self::processKeyBytes($key);
        
        if ($mode === 'cbc') {
            $iv = isset($options['iv']) ? $options['iv'] : '1234567890abcdef';
            $ivBytes = substr($iv, 0, 16); // 16字节IV
            
            $decrypted = openssl_decrypt($encrypted, 'AES-128-CBC', $keyBytes, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $ivBytes);
        } else {
            // ECB模式
            $decrypted = openssl_decrypt($encrypted, 'AES-128-ECB', $keyBytes, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING);
        }
        
        if ($decrypted === false) {
            return false;
        }
        
        // 移除Zero Padding
        $decrypted = self::removeZeroPadding($decrypted);
        
        return $decrypted;
    }
    
    /**
     * 处理密钥字节 - 模拟lua-lockbox的Array.fromString
     */
    private static function processKeyBytes($key) {
        // 直接转换字符串为字节，不截断或填充
        // 这是lua-lockbox的Array.fromString行为
        return $key;
    }
    
    /**
     * Zero Padding（lua-lockbox默认）
     */
    private static function zeroPadding($data, $blockSize) {
        $length = strlen($data);
        $pad = $blockSize - ($length % $blockSize);
        if ($pad == $blockSize) {
            return $data; // 刚好是blockSize的倍数，不填充
        }
        return $data . str_repeat("\0", $pad);
    }
    
    /**
     * 移除Zero Padding
     */
    private static function removeZeroPadding($data) {
        // 移除末尾的零字节
        return rtrim($data, "\0");
    }
}

// 测试代码
function testZiMaoCompat() {
    $text = "紫猫";
    $pwd = "m.zimaoxy.com";
    
    echo "=== 兼容紫猫插件AES加解密测试 ===\n";
    
    // 测试CBC模式
    echo "测试CBC模式:\n";
    $options = ['mode' => 'cbc', 'iv' => '1234567890abcdef'];
    
    // 测试解密已知密文
    $encryptedHex = "76301E34ECD92CBFC5E2D65075A57DC1";
    $decrypted = ZiMaoAESCompat::decode($encryptedHex, $pwd, $options);
    echo "对密文[$encryptedHex]解密结果: [$decrypted]\n";
    echo "解密验证: " . ($decrypted === $text ? "通过" : "失败") . "\n";
    
    // 测试加密
    $encrypted = ZiMaoAESCompat::encode($text, $pwd, $options);
    echo "对明文[$text]加密结果: [$encrypted]\n";
    echo "加密结果与期望匹配: " . (strcasecmp($encrypted, $encryptedHex) === 0 ? "是" : "否") . "\n";
    
    // 测试循环加密解密
    $roundTrip = ZiMaoAESCompat::decode($encrypted, $pwd, $options);
    echo "循环解密结果: [$roundTrip]\n";
    echo "循环验证: " . ($roundTrip === $text ? "通过" : "失败") . "\n";
}

// 运行测试
// testZiMaoCompat();
// $text = "紫猫123";
// $pwd = "m.zimaoxy.com";
// $options = ['mode' => 'cbc', 'iv' => '1234567890abcdef'];
// $encrypted = ZiMaoAESCompat::encode($text, $pwd, $options);
// echo($encrypted);
?>