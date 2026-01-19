// Shadowsocks AEAD 密码器实现
//
// 这个文件实现了 Shadowsocks AEAD 加密的密码器接口
// 核心功能：
// 1. 使用 HKDF 从主密钥和 salt 派生子密钥
// 2. 创建各种 AEAD 加密器（AES-GCM, ChaCha20-Poly1305 等）
// 3. 提供加密器和解密器的创建方法
package shadowaead

import (
	"crypto/aes"                   // AES 加密算法
	"crypto/cipher"                // 加密接口
	"crypto/sha1"                  // SHA1 哈希
	"io"                           // 输入输出
	"strconv"                      // 字符串转换

	"github.com/metacubex/chacha"                   // ChaCha 加密实现
	"gitlab.com/go-extension/aes-ccm"               // AES-CCM 模式
	"golang.org/x/crypto/chacha20poly1305"          // ChaCha20-Poly1305
	"golang.org/x/crypto/hkdf"                      // HKDF 密钥派生
)

// Cipher 接口定义了 Shadowsocks AEAD 密码器的核心操作
//
// Shadowsocks AEAD 的特点：
// 1. 每个连接/包使用独立的 salt
// 2. 通过 HKDF 从主密钥和 salt 派生子密钥
// 3. 使用派生的子密钥创建 AEAD 加密器
type Cipher interface {
	KeySize() int                                 // 返回主密钥（PSK）的字节长度
	SaltSize() int                                // 返回 salt（盐值）的字节长度
	Encrypter(salt []byte) (cipher.AEAD, error)   // 根据 salt 创建加密器
	Decrypter(salt []byte) (cipher.AEAD, error)   // 根据 salt 创建解密器
}

// KeySizeError 表示密钥长度错误
//
// 当提供的密钥长度不符合算法要求时返回此错误
type KeySizeError int

func (e KeySizeError) Error() string {
	return "key size error: need " + strconv.Itoa(int(e)) + " bytes"
}

// hkdfSHA1 使用 HKDF (HMAC-based Key Derivation Function) 从主密钥派生子密钥
//
// HKDF 是标准化的密钥派生函数，基于 HMAC
//
// 参数说明：
//   secret: 主密钥（预共享密钥 PSK）
//   salt:   随机盐值（每个连接/包不同）
//   info:   上下文信息（这里是 "ss-subkey"，表示 Shadowsocks 子密钥）
//   outkey: 输出的派生密钥缓冲区
//
// 为什么使用 HKDF？
// - 提取：从可能不均匀的输入密钥材料中提取密钥
// - 扩展：将短密钥扩展为所需长度的密钥
// - 分离：相同的主密钥通过不同的 salt 派生出不同的子密钥
//
// 安全性：
// - 相同的 PSK + 不同的 salt → 不同的子密钥
// - 防止密钥重用
// - 提供前向安全性
func hkdfSHA1(secret, salt, info, outkey []byte) {
	// 创建一个基于 SHA1 的 HKDF 读取器
	r := hkdf.New(sha1.New, secret, salt, info)

	// 从 HKDF 读取器读取足够的字节填充 outkey
	// 这会执行完整的密钥派生过程
	if _, err := io.ReadFull(r, outkey); err != nil {
		panic(err) // 如果读取失败（理论上不应该发生），则 panic
	}
}

// metaCipher 是通用的 AEAD 密码器结构
//
// 它实现了 Cipher 接口，提供了密码器的通用框架
// 具体的 AEAD 算法由 makeAEAD 函数决定
type metaCipher struct {
	psk      []byte                                  // 预共享密钥 (Pre-Shared Key)
	makeAEAD func(key []byte) (cipher.AEAD, error)   // 从密钥创建 AEAD 的函数
}

// KeySize 返回主密钥的长度
//
// 这个长度决定了密码器的类型（如 AES-128, AES-256）
func (a *metaCipher) KeySize() int {
	return len(a.psk)
}

// SaltSize 返回 salt（盐值）的长度
//
// Salt 大小规则：
// - 如果主密钥 > 16 字节，salt 大小 = 主密钥大小
// - 如果主密钥 <= 16 字节，salt 大小 = 16 字节
//
// 为什么这样设计？
// - 保证足够的安全性（至少 16 字节）
// - 与密钥大小相关，增加熵
// - 对于短密钥，使用固定的 16 字节 salt
func (a *metaCipher) SaltSize() int {
	if ks := a.KeySize(); ks > 16 {
		return ks
	}
	return 16
}

// Encrypter 根据给定的 salt 创建加密器
//
// 这是发送方使用的函数，用于创建 AEAD 加密器
//
// 流程：
// 1. 使用 HKDF 从 psk + salt + info 派生出子密钥
// 2. 使用子密钥创建 AEAD 加密器
//
// 为什么每次都需要 salt？
// - 每个连接/包使用不同的 salt
// - 确保即使使用相同的密码，每次会话的加密密钥也不同
// - 防止重放攻击
// - 提供前向安全性（密钥泄露只影响一个连接/包）
func (a *metaCipher) Encrypter(salt []byte) (cipher.AEAD, error) {
	// 1. 分配子密钥缓冲区
	subkey := make([]byte, a.KeySize())

	// 2. 使用 HKDF 派生子密钥
	//    psk: 主密钥
	//    salt: 随机盐值（每个连接/包不同）
	//    info: "ss-subkey"（Shadowsocks 子密钥的标识）
	//    subkey: 输出的派生密钥
	hkdfSHA1(a.psk, salt, []byte("ss-subkey"), subkey)

	// 3. 使用派生的子密钥创建 AEAD 加密器
	//    makeAEAD 是具体的算法实现（如 AES-GCM, ChaCha20-Poly1305）
	return a.makeAEAD(subkey)
}

// Decrypter 根据给定的 salt 创建解密器
//
// 这是接收方使用的函数，用于创建 AEAD 解密器
//
// 流程：
// 1. 使用 HKDF 从 psk + salt + info 派生出相同的子密钥
// 2. 使用子密钥创建 AEAD 解密器
//
// 重要：加密和解密使用相同的密钥派生过程
// 只要主密钥（PSK）相同，salt 相同，派生出的子密钥就相同
// 这是 AEAD 对称加密的基础
func (a *metaCipher) Decrypter(salt []byte) (cipher.AEAD, error) {
	// 1. 分配子密钥缓冲区
	subkey := make([]byte, a.KeySize())

	// 2. 使用相同的 HKDF 过程派生子密钥
	//    重要：必须使用与 Encrypter 完全相同的参数
	hkdfSHA1(a.psk, salt, []byte("ss-subkey"), subkey)

	// 3. 使用派生的子密钥创建 AEAD 解密器
	//    注意：AEAD 的加密和解密使用相同的算法
	return a.makeAEAD(subkey)
}

// ============================================
// AES-GCM 实现
// ============================================

// aesGCM 创建一个 AES-GCM AEAD 加密器
//
// AES-GCM:
// - AES: 高级加密标准 (Advanced Encryption Standard)
// - GCM: 伽罗瓦/计数器模式 (Galois/Counter Mode)
//
// 优点：
// - 同时提供加密和认证
// - 性能优秀（有硬件加速 AES-NI）
// - 广泛支持
//
// 适用场景：大多数通用用途，特别是有 AES 硬件加速的设备
func aesGCM(key []byte) (cipher.AEAD, error) {
	// 1. 使用密钥创建 AES 分组密码
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	// 2. 将 AES 分组密码转换为 GCM 模式的 AEAD
	//    GCM 自动处理认证标签的生成和验证
	return cipher.NewGCM(blk)
}

// AESGCM 创建一个新的 AES-GCM 密码器
//
// 参数 psk (预共享密钥) 的长度必须是：
// - 16 字节 → AES-128-GCM
// - 24 字节 → AES-192-GCM
// - 32 字节 → AES-256-GCM
//
// 返回的 Cipher 可以根据不同的 salt 创建加密器和解密器
func AESGCM(psk []byte) (Cipher, error) {
	switch l := len(psk); l {
	case 16, 24, 32: // 支持 AES-128/192/256
	default:
		return nil, aes.KeySizeError(l)
	}

	// 返回 metaCipher 实例
	// psk: 主密钥
	// makeAEAD: aesGCM 函数，用于从子密钥创建 AES-GCM AEAD
	return &metaCipher{psk: psk, makeAEAD: aesGCM}, nil
}

// ============================================
// AES-CCM 实现
// ============================================

// aesCCM 创建一个 AES-CCM AEAD 加密器
//
// AES-CCM:
// - AES: 高级加密标准
// - CCM: Counter with CBC-MAC（带 CBC-MAC 的计数器模式）
//
// 优点：
// - 在某些硬件上性能更好
// - 适合资源受限的设备
// - 兼容性好
//
// 适用场景：嵌入式设备、资源受限系统
func aesCCM(key []byte) (cipher.AEAD, error) {
	// 1. 使用密钥创建 AES 分组密码
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	// 2. 将 AES 分组密码转换为 CCM 模式的 AEAD
	return ccm.NewCCM(blk)
}

// AESCCM 创建一个新的 AES-CCM 密码器
//
// 参数 psk (预共享密钥) 的长度必须是：
// - 16 字节 → AES-128-CCM
// - 24 字节 → AES-192-CCM
// - 32 字节 → AES-256-CCM
func AESCCM(psk []byte) (Cipher, error) {
	switch l := len(psk); l {
	case 16, 24, 32: // 支持 AES-128/192/256
	default:
		return nil, aes.KeySizeError(l)
	}

	return &metaCipher{psk: psk, makeAEAD: aesCCM}, nil
}

// ============================================
// ChaCha20-Poly1305 实现
// ============================================

// Chacha20Poly1305 创建一个新的 ChaCha20-Poly1305 密码器
//
// ChaCha20-Poly1305:
// - ChaCha20: 流密码，设计用于替代 AES
// - Poly1305: 消息认证码
//
// 优点：
// - 软件实现性能优异
// - 安全性高
// - 适合移动设备
//
// 适用场景：
// - 没有 AES 硬件加速的设备
// - 移动设备
// - 需要高安全性的场景
//
// 密钥长度：必须是 32 字节（256 位）
func Chacha20Poly1305(psk []byte) (Cipher, error) {
	// 验证密钥长度
	if len(psk) != chacha20poly1305.KeySize {
		return nil, KeySizeError(chacha20poly1305.KeySize)
	}

	// 使用 Go 标准库的 chacha20poly1305.New 创建 AEAD
	return &metaCipher{psk: psk, makeAEAD: chacha20poly1305.New}, nil
}

// XChacha20Poly1305 创建一个新的 XChaCha20-Poly1305 密码器
//
// XChaCha20-Poly1305:
// - XChaCha20: ChaCha20 的扩展版本
// - 使用更长的 nonce（192 位 vs 96 位）
//
// 优点：
// - 可以安全地使用随机 nonce（无需计数器）
// - 更适合需要大量加密的场景
// - 安全性更高
//
// 密钥长度：必须是 32 字节（256 位）
func XChacha20Poly1305(psk []byte) (Cipher, error) {
	// 验证密钥长度
	if len(psk) != chacha20poly1305.KeySize {
		return nil, KeySizeError(chacha20poly1305.KeySize)
	}

	// 使用 XChaCha20 变体
	return &metaCipher{psk: psk, makeAEAD: chacha20poly1305.NewX}, nil
}

// ============================================
// ChaCha8-Poly1305 实现（速度优化版本）
// ============================================

// Chacha8Poly1305 创建一个新的 ChaCha8-Poly1305 密码器
//
// ChaCha8-Poly1305:
// - ChaCha8: 只使用 8 轮迭代（vs ChaCha20 的 20 轮）
// - Poly1305: 消息认证码
//
// 优点：
// - 速度更快（轮数少）
// - 对大多数应用仍然足够安全
//
// 缺点：
// - 安全性略低于 ChaCha20（但仍然可以接受）
//
// 适用场景：
// - 性能优先的场景
// - 资源受限的设备
//
// 密钥长度：必须是 32 字节（256 位）
func Chacha8Poly1305(psk []byte) (Cipher, error) {
	if len(psk) != chacha.KeySize {
		return nil, KeySizeError(chacha.KeySize)
	}

	return &metaCipher{psk: psk, makeAEAD: chacha.NewChaCha8IETFPoly1305}, nil
}

// XChacha8Poly1305 创建一个新的 XChaCha8-Poly1305 密码器
//
// XChaCha8-Poly1305:
// - XChaCha8: ChaCha8 的扩展版本
// - 使用更长的 nonce
//
// 特点：
// - 结合了 ChaCha8 的速度优势
// - 和 XChaCha20 的长 nonce 优势
//
// 适用场景：
// - 需要速度和安全性平衡
// - 需要使用随机 nonce
//
// 密钥长度：必须是 32 字节（256 位）
func XChacha8Poly1305(psk []byte) (Cipher, error) {
	if len(psk) != chacha.KeySize {
		return nil, KeySizeError(chacha.KeySize)
	}

	return &metaCipher{psk: psk, makeAEAD: chacha.NewXChaCha20IETFPoly1305}, nil
}
