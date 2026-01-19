// Shadowsocks 核心密码器选择和密钥派生
//
// 这个文件是 Shadowsocks 加密的入口点，负责：
// 1. 根据名称选择加密算法（AEAD 或 Stream）
// 2. 从密码派生密钥（KDF）
// 3. 创建加密/解密包装器
package core

import (
	"crypto/md5"
	"errors"
	"net"
	"sort"
	"strings"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/transport/shadowsocks/shadowaead"
	"github.com/metacubex/mihomo/transport/shadowsocks/shadowstream"
)

// Cipher 是 Shadowsocks 密码器的统一接口
//
// 它同时支持：
// - StreamConnCipher: TCP 流加密（AEAD 模式或 Stream 模式）
// - PacketConnCipher: UDP 包加密（AEAD 模式或 Stream 模式）
type Cipher interface {
	StreamConnCipher
	PacketConnCipher
}

// StreamConnCipher 定义了 TCP 连接的加密接口
//
// 用于包装 TCP 连接，提供透明的加密/解密
type StreamConnCipher interface {
	StreamConn(net.Conn) net.Conn
}

// PacketConnCipher 定义了 UDP 连接的加密接口
//
// 用于包装 UDP 连接，提供透明的加密/解密
type PacketConnCipher interface {
	PacketConn(N.EnhancePacketConn) N.EnhancePacketConn
}

// ErrCipherNotSupported 表示不支持的加密算法
//
// 某些算法因为安全问题不再支持
var ErrCipherNotSupported = errors.New("cipher not supported")

// AEAD 加密算法常量定义
//
// AEAD (Authenticated Encryption with Associated Data) 是带认证的加密
// 提供机密性和完整性保证
const (
	aeadAes128Gcm         = "AEAD_AES_128_GCM"  // AES-128 GCM 模式
	aeadAes192Gcm         = "AEAD_AES_192_GCM"  // AES-192 GCM 模式
	aeadAes256Gcm         = "AEAD_AES_256_GCM"  // AES-256 GCM 模式
	aeadChacha20Poly1305  = "AEAD_CHACHA20_POLY1305"  // ChaCha20-Poly1305
	aeadXChacha20Poly1305 = "AEAD_XCHACHA20_POLY1305" // XChaCha20-Poly1305（扩展 nonce）
	aeadChacha8Poly1305   = "AEAD_CHACHA8_POLY1305"   // ChaCha8-Poly1305（8轮迭代）
	aeadXChacha8Poly1305  = "AEAD_XCHACHA8_POLY1305"  // XChaCha8-Poly1305
	aeadAes128Ccm         = "AEAD_AES_128_CCM"  // AES-128 CCM 模式
	aeadAes192Ccm         = "AEAD_AES_192_CCM"  // AES-192 CCM 模式
	aeadAes256Ccm         = "AEAD_AES_256_CCM"  // AES-256 CCM 模式
)

// AEAD 加密算法列表
//
// 映射关系：算法名称 → {密钥大小, 构造函数}
//
// 密钥大小说明：
// - AES-128: 16 字节（128 位）
// - AES-192: 24 字节（192 位）
// - AES-256: 32 字节（256 位）
// - ChaCha 系列: 32 字节（256 位）
var aeadList = map[string]struct {
	KeySize int                                    // 密钥大小（字节）
	New     func([]byte) (shadowaead.Cipher, error) // 构造函数
}{
	aeadAes128Gcm:         {16, shadowaead.AESGCM},  // AES-128-GCM，适合大多数场景
	aeadAes192Gcm:         {24, shadowaead.AESGCM},  // AES-192-GCM，中等安全性
	aeadAes256Gcm:         {32, shadowaead.AESGCM},  // AES-256-GCM，最高安全性
	aeadChacha20Poly1305:  {32, shadowaead.Chacha20Poly1305},  // 软件实现快，适合移动设备
	aeadXChacha20Poly1305: {32, shadowaead.XChacha20Poly1305}, // 扩展 nonce，更安全
	aeadChacha8Poly1305:   {32, shadowaead.Chacha8Poly1305},   // 8轮迭代，速度快
	aeadXChacha8Poly1305:  {32, shadowaead.XChacha8Poly1305},  // XChaCha8，平衡速度和安全
	aeadAes128Ccm:         {16, shadowaead.AESCCM},  // AES-128-CCM，兼容性好
	aeadAes192Ccm:         {24, shadowaead.AESCCM},  // AES-192-CCM
	aeadAes256Ccm:         {32, shadowaead.AESCCM},  // AES-256-CCM
}

// Stream 加密算法列表（旧版，不推荐使用）
//
// 这些是传统的流密码，不如 AEAD 安全
// 仅为了向后兼容保留
var streamList = map[string]struct {
	KeySize int                                          // 密钥大小（字节）
	New     func(key []byte) (shadowstream.Cipher, error) // 构造函数
}{
	"RC4-MD5":       {16, shadowstream.RC4MD5},   // RC4-MD5，不安全
	"AES-128-CTR":   {16, shadowstream.AESCTR},   // AES-128 CTR 模式
	"AES-192-CTR":   {24, shadowstream.AESCTR},   // AES-192 CTR 模式
	"AES-256-CTR":   {32, shadowstream.AESCTR},   // AES-256 CTR 模式
	"AES-128-CFB":   {16, shadowstream.AESCFB},   // AES-128 CFB 模式
	"AES-192-CFB":   {24, shadowstream.AESCFB},   // AES-192 CFB 模式
	"AES-256-CFB":   {32, shadowstream.AESCFB},   // AES-256 CFB 模式
	"CHACHA20":      {32, shadowstream.ChaCha20}, // ChaCha20 原始版本
	"CHACHA20-IETF": {32, shadowstream.Chacha20IETF}, // ChaCha20 IETF 标准版本
	"XCHACHA20":     {32, shadowstream.Xchacha20},    // XChaCha20 扩展版本
}

// ListCipher 返回所有支持的加密算法名称（按字母序排序）
//
// 返回值包括 AEAD 算法和 Stream 算法
// 用于展示可用的加密选项
func ListCipher() []string {
	var l []string
	// 添加所有 AEAD 算法
	for k := range aeadList {
		l = append(l, k)
	}
	// 添加所有 Stream 算法
	for k := range streamList {
		l = append(l, k)
	}
	sort.Strings(l) // 字母序排序
	return l
}

// PickCipher 根据名称创建密码器
//
// 这是创建 Shadowsocks 密码器的主要入口点
//
// 参数：
//   name: 加密算法名称（如 "aes-256-gcm"）
//   key: 预共享密钥（可选，如果为空则从 password 派生）
//   password: 密码（可选，仅在 key 为空时使用）
//
// 返回：
//   Cipher: 密码器实例
//   error: 错误信息（算法不支持或密钥长度错误）
//
// 示例：
//   // 使用密钥
//   cipher, err := PickCipher("aes-256-gcm", key32bytes, "")
//
//   // 使用密码（会派生密钥）
//   cipher, err := PickCipher("aes-256-gcm", nil, "my_password")
func PickCipher(name string, key []byte, password string) (Cipher, error) {
	// 转换为大写以支持大小写不敏感的输入
	name = strings.ToUpper(name)

	// 处理算法名称别名
	// 某些配置使用不同的名称，需要映射到标准名称
	switch name {
	case "DUMMY":
		// DUMMY: 不加密，仅用于测试
		return &dummy{}, nil
	case "CHACHA20-IETF-POLY1305":
		// 标准的 ChaCha20-Poly1305
		name = aeadChacha20Poly1305
	case "XCHACHA20-IETF-POLY1305":
		// 扩展 nonce 版本
		name = aeadXChacha20Poly1305
	case "AES-128-GCM":
		name = aeadAes128Gcm
	case "AES-192-GCM":
		name = aeadAes192Gcm
	case "AES-256-GCM":
		name = aeadAes256Gcm
	case "CHACHA8-IETF-POLY1305":
		name = aeadChacha8Poly1305
	case "XCHACHA8-IETF-POLY1305":
		name = aeadXChacha8Poly1305
	case "AES-128-CCM":
		name = aeadAes128Ccm
	case "AES-192-CCM":
		name = aeadAes192Ccm
	case "AES-256-CCM":
		name = aeadAes256Ccm
	}

	// 尝试创建 AEAD 密码器（推荐）
	if choice, ok := aeadList[name]; ok {
		// 如果没有提供密钥，从密码派生
		if len(key) == 0 {
			key = Kdf(password, choice.KeySize)
		}
		// 验证密钥长度
		if len(key) != choice.KeySize {
			return nil, shadowaead.KeySizeError(choice.KeySize)
		}
		// 创建 AEAD 密码器
		aead, err := choice.New(key)
		return &AeadCipher{Cipher: aead, Key: key}, err
	}

	// 尝试创建 Stream 密码器（旧版，不推荐）
	if choice, ok := streamList[name]; ok {
		// 如果没有提供密钥，从密码派生
		if len(key) == 0 {
			key = Kdf(password, choice.KeySize)
		}
		// 验证密钥长度
		if len(key) != choice.KeySize {
			return nil, shadowstream.KeySizeError(choice.KeySize)
		}
		// 创建 Stream 密码器
		ciph, err := choice.New(key)
		return &StreamCipher{Cipher: ciph, Key: key}, err
	}

	// 算法不支持
	return nil, ErrCipherNotSupported
}

// AeadCipher 包装 AEAD 密码器，实现 Cipher 接口
//
// AEAD (Authenticated Encryption with Associated Data) 提供加密和认证
// 这是最安全和推荐的加密模式
type AeadCipher struct {
	shadowaead.Cipher  // 嵌入的 AEAD 密码器
	Key []byte         // 预共享密钥（保存用于可能的再使用）
}

// StreamConn 创建加密的 TCP 连接
//
// 返回的连接会自动处理所有加密/解密操作
// 上层代码可以像使用普通连接一样使用它
func (aead *AeadCipher) StreamConn(c net.Conn) net.Conn {
	return shadowaead.NewConn(c, aead)
}

// PacketConn 创建加密的 UDP 连接
//
// 返回的连接会自动处理每个数据包的加密/解密
// 上层代码可以像使用普通连接一样使用它
func (aead *AeadCipher) PacketConn(c N.EnhancePacketConn) N.EnhancePacketConn {
	return shadowaead.NewPacketConn(c, aead)
}

// StreamCipher 包装流密码器，实现 Cipher 接口
//
// 流密码是旧版本的加密方式，不如 AEAD 安全
// 仅为了向后兼容保留
type StreamCipher struct {
	shadowstream.Cipher  // 嵌入的流密码器
	Key []byte            // 预共享密钥
}

// StreamConn 创建加密的 TCP 连接（使用流密码）
func (ciph *StreamCipher) StreamConn(c net.Conn) net.Conn {
	return shadowstream.NewConn(c, ciph)
}

// PacketConn 创建加密的 UDP 连接（使用流密码）
func (ciph *StreamCipher) PacketConn(c N.EnhancePacketConn) N.EnhancePacketConn {
	return shadowstream.NewPacketConn(c, ciph)
}

// dummy 是一个不加密的密码器
//
// 仅用于测试和调试，生产环境不应使用
type dummy struct{}

// StreamConn 返回原始连接，不加密
func (dummy) StreamConn(c net.Conn) net.Conn {
	return c
}

// PacketConn 返回原始连接，不加密
func (dummy) PacketConn(c N.EnhancePacketConn) N.EnhancePacketConn {
	return c
}

// Kdf (Key Derivation Function) 从密码派生密钥
//
// 这是 Shadowsocks 原版的密钥派生函数，使用 MD5
//
// 工作原理：
// 1. 重复应用 MD5 哈希
// 2. 每次将前一次的哈希结果和密码拼接
// 3. 直到生成足够的密钥长度
//
// 参数：
//   password: 用户密码
//   keyLen: 需要的密钥长度（字节）
//
// 返回：
//   []byte: 派生的密钥
//
// 示例（生成 32 字节密钥）：
//   b = md5("" + password)
//   prev = b
//   b = md5(prev + password) + b
//   prev = md5(prev + password)
//   b = md5(prev + password) + b
//   ... 重复直到 len(b) >= 32
//
// 注意：
// - 这个方法使用 MD5，已经不够安全
// - 但为了兼容性保留
// - 新实现建议使用 HKDF（shadowaead 包中使用）
func Kdf(password string, keyLen int) []byte {
	var b, prev []byte
	h := md5.New()

	// 循环直到生成足够的密钥长度
	for len(b) < keyLen {
		// 第一次：prev 为空，后续使用前一次的哈希结果
		h.Write(prev)
		// 写入密码
		h.Write([]byte(password))
		// 追加到结果
		b = h.Sum(b)
		// 保存最后一次的哈希结果用于下次迭代
		prev = b[len(b)-h.Size():]
		// 重置哈希器
		h.Reset()
	}

	// 截取所需长度
	return b[:keyLen]
}
