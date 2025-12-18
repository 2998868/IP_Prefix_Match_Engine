package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// FastIPRule IP规则
type FastIPRule struct {
	Network uint32 // 网络地址
	Mask    uint32 // 掩码
	MaskLen int    // 掩码长度
	Port    int    // 端口，-1表示不限制
	Rule    string // 原始规则
}

// RadixNode 基数树节点
// type RadixNode struct {
// 	Rules    []FastIPRule    // 当前节点的规则
// 	Children [2]*RadixNode   // 0和1两个子节点
// 	IsLeaf   bool           // 是否叶子节点
// }

// UltraFastIPMatcher 高性能IP匹配器
type UltraFastIPMatcher struct {
	// 按掩码长度分组存储，避免深度遍历
	rulesByMask [33][]FastIPRule // 0-32位掩码的规则
	
	// 快速查找表：前16位 -> 规则列表
	quickLookup [65536][]FastIPRule
	
	// 全匹配规则缓存
	exactRules map[uint32][]FastIPRule
	
	mu sync.RWMutex
}

// NewUltraFastIPMatcher 创建高性能匹配器
func NewUltraFastIPMatcher() *UltraFastIPMatcher {
	return &UltraFastIPMatcher{
		exactRules: make(map[uint32][]FastIPRule),
	}
}

// parseRule 解析规则
func (m *UltraFastIPMatcher) parseRule(rule string) (*FastIPRule, error) {
	//var ip net.IP
	var mask net.IPMask
	var port int = -1
	
	// 解析端口
	if strings.Contains(rule, ":") && !strings.Contains(rule, "/") {
		parts := strings.Split(rule, ":")
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid format: %s", rule)
		}
		rule = parts[0]
		if p, err := strconv.Atoi(parts[1]); err == nil {
			port = p
		}
	}
	
	// 解析IP/CIDR
	var ipUint uint32
	if strings.Contains(rule, "/") {
		ip, ipNet, err := net.ParseCIDR(rule)
		if err != nil {
			return nil, err
		}
		if ip.To4() == nil {
			return nil, fmt.Errorf("IPv6 not supported")
		}
		mask = ipNet.Mask
		ipUint = ipToUint32(ip.To4())
	} else {
		ip := net.ParseIP(rule)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP: %s", rule)
		}
		if ip.To4() == nil {
			return nil, fmt.Errorf("IPv6 not supported")
		}
		mask = net.CIDRMask(32, 32) // 精确匹配
		ipUint = ipToUint32(ip.To4())
	}
	maskLen, _ := mask.Size()
	maskUint := uint32(0xFFFFFFFF << (32 - maskLen))
	
	return &FastIPRule{
		Network: ipUint & maskUint,
		Mask:    maskUint,
		MaskLen: maskLen,
		Port:    port,
		Rule:    rule,
	}, nil
}

// AddRule 添加规则
func (m *UltraFastIPMatcher) AddRule(rule string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	
	fastRule, err := m.parseRule(rule)
	if err != nil {
		return err
	}
	
	// 按掩码长度分组存储
	m.rulesByMask[fastRule.MaskLen] = append(m.rulesByMask[fastRule.MaskLen], *fastRule)
	
	// 构建快速查找表（前16位）
	if fastRule.MaskLen >= 16 {
		prefix16 := fastRule.Network >> 16
		m.quickLookup[prefix16] = append(m.quickLookup[prefix16], *fastRule)
	}
	
	// 精确匹配缓存
	if fastRule.MaskLen == 32 {
		m.exactRules[fastRule.Network] = append(m.exactRules[fastRule.Network], *fastRule)
	}
	
	return nil
}

// FinalizeBuild 完成构建，优化数据结构
func (m *UltraFastIPMatcher) FinalizeBuild() {
	m.mu.Lock()
	defer m.mu.Unlock()
	
	// 对每个掩码长度的规则按优先级排序
	for i := 0; i < 33; i++ {
		if len(m.rulesByMask[i]) > 0 {
			sort.Slice(m.rulesByMask[i], func(a, b int) bool {
				return m.rulesByMask[i][a].MaskLen > m.rulesByMask[i][b].MaskLen
			})
		}
	}
	
	// 优化快速查找表
	for i := 0; i < 65536; i++ {
		if len(m.quickLookup[i]) > 0 {
			sort.Slice(m.quickLookup[i], func(a, b int) bool {
				return m.quickLookup[i][a].MaskLen > m.quickLookup[i][b].MaskLen
			})
		}
	}
}

// Match 匹配IP
func (m *UltraFastIPMatcher) Match(targetIP string) ([]FastIPRule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	var ip net.IP
	var port int = -1
	
	// 解析目标IP和端口
	if strings.Contains(targetIP, ":") {
		parts := strings.Split(targetIP, ":")
		if len(parts) == 2 {
			ip = net.ParseIP(parts[0])
			if p, err := strconv.Atoi(parts[1]); err == nil {
				port = p
			}
		}
	} else {
		ip = net.ParseIP(targetIP)
	}
	
	if ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("invalid IPv4: %s", targetIP)
	}
	
	ipUint := ipToUint32(ip.To4())
	var results []FastIPRule
	
	// 1. 快速精确匹配
	if exactRules, exists := m.exactRules[ipUint]; exists {
		for _, rule := range exactRules {
			if port == -1 || rule.Port == -1 || rule.Port == port {
				results = append(results, rule)
			}
		}
	}
	
	// 2. 使用快速查找表（前16位）
	prefix16 := ipUint >> 16
	if quickRules := m.quickLookup[prefix16]; len(quickRules) > 0 {
		for _, rule := range quickRules {
			if rule.MaskLen < 32 && (ipUint&rule.Mask) == rule.Network {
				if port == -1 || rule.Port == -1 || rule.Port == port {
					results = append(results, rule)
				}
			}
		}
	}
	
	// 3. 检查短掩码规则（< 16位）
	for maskLen := 0; maskLen < 16; maskLen++ {
		for _, rule := range m.rulesByMask[maskLen] {
			if (ipUint & rule.Mask) == rule.Network {
				if port == -1 || rule.Port == -1 || rule.Port == port {
					results = append(results, rule)
				}
			}
		}
	}
	
	// 按掩码长度排序（最长匹配优先）
	sort.Slice(results, func(i, j int) bool {
		return results[i].MaskLen > results[j].MaskLen
	})
	
	return results, nil
}

// GetBestMatch 获取最佳匹配
func (m *UltraFastIPMatcher) GetBestMatch(targetIP string) (*FastIPRule, error) {
	matches, err := m.Match(targetIP)
	if err != nil {
		return nil, err
	}
	if len(matches) == 0 {
		return nil, nil
	}
	return &matches[0], nil
}

// Stats 获取统计信息
func (m *UltraFastIPMatcher) Stats() map[string]int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	stats := map[string]int{
		"total_rules":      0,
		"exact_rules":      len(m.exactRules),
		"quick_lookup_entries": 0,
	}
	
	for i := 0; i < 33; i++ {
		stats["total_rules"] += len(m.rulesByMask[i])
	}
	
	for i := 0; i < 65536; i++ {
		if len(m.quickLookup[i]) > 0 {
			stats["quick_lookup_entries"]++
		}
	}
	
	return stats
}

// DetailedStats 获取详细统计信息
func (m *UltraFastIPMatcher) DetailedStats() {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	fmt.Println("\n=== Ultra Fast IP Matcher 详细数据结构统计 ===")
	
	// 1. rulesByMask 统计
	fmt.Println("\n1. rulesByMask 数组统计 (按掩码长度分组):")
	totalRules := 0
	nonEmptyMasks := 0
	maxRulesInMask := 0
	maxMaskLen := -1
	
	for i := 0; i < 33; i++ {
		rulesCount := len(m.rulesByMask[i])
		if rulesCount > 0 {
			fmt.Printf("   掩码长度 %2d: %6d 条规则\n", i, rulesCount)
			nonEmptyMasks++
			if rulesCount > maxRulesInMask {
				maxRulesInMask = rulesCount
				maxMaskLen = i
			}
		}
		totalRules += rulesCount
	}
	
	fmt.Printf("   总计: %d 条规则分布在 %d 个不同掩码长度中\n", totalRules, nonEmptyMasks)
	fmt.Printf("   最大单组规则数: %d (掩码长度 %d)\n", maxRulesInMask, maxMaskLen)
	
	// 2. quickLookup 统计
	fmt.Println("\n2. quickLookup 快速查找表统计 (前16位索引):")
	quickLookupEntries := 0
	totalQuickRules := 0
	maxQuickRules := 0
	maxQuickIndex := -1
	
	for i := 0; i < 65536; i++ {
		rulesCount := len(m.quickLookup[i])
		if rulesCount > 0 {
			quickLookupEntries++
			totalQuickRules += rulesCount
			if rulesCount > maxQuickRules {
				maxQuickRules = rulesCount
				maxQuickIndex = i
			}
		}
	}
	
	fmt.Printf("   有效条目数: %d / 65536 (%.2f%%)\n", 
		quickLookupEntries, float64(quickLookupEntries)/65536*100)
	fmt.Printf("   总快速查找规则: %d\n", totalQuickRules)
	if quickLookupEntries > 0 {
		fmt.Printf("   平均每个条目规则数: %.2f\n", float64(totalQuickRules)/float64(quickLookupEntries))
		fmt.Printf("   最大单条目规则数: %d (索引 0x%04X)\n", maxQuickRules, maxQuickIndex)
	}
	
	// 3. exactRules 统计
	fmt.Println("\n3. exactRules 精确匹配缓存统计:")
	exactEntries := len(m.exactRules)
	totalExactRules := 0
	maxExactRules := 0
	var maxExactIP uint32
	
	for ip, rules := range m.exactRules {
		rulesCount := len(rules)
		totalExactRules += rulesCount
		if rulesCount > maxExactRules {
			maxExactRules = rulesCount
			maxExactIP = ip
		}
	}
	
	fmt.Printf("   精确匹配IP数: %d\n", exactEntries)
	fmt.Printf("   总精确匹配规则: %d\n", totalExactRules)
	if exactEntries > 0 {
		fmt.Printf("   平均每个IP规则数: %.2f\n", float64(totalExactRules)/float64(exactEntries))
		fmt.Printf("   最大单IP规则数: %d (IP: %d.%d.%d.%d)\n", 
			maxExactRules,
			(maxExactIP>>24)&0xFF,
			(maxExactIP>>16)&0xFF,
			(maxExactIP>>8)&0xFF,
			maxExactIP&0xFF)
	}
	
	// 4. 内存使用估算
	fmt.Println("\n4. 内存使用估算:")
	
	// rulesByMask 内存
	rulesByMaskMem := totalRules * 32 // 每个FastIPRule约32字节
	fmt.Printf("   rulesByMask: ~%.2f MB\n", float64(rulesByMaskMem)/1024/1024)
	
	// quickLookup 内存
	quickLookupMem := totalQuickRules * 32 // 规则数据
	quickLookupMem += 65536 * 24 // slice header开销
	fmt.Printf("   quickLookup: ~%.2f MB\n", float64(quickLookupMem)/1024/1024)
	
	// exactRules 内存
	exactRulesMem := totalExactRules * 32 // 规则数据
	exactRulesMem += exactEntries * 32 // map开销
	fmt.Printf("   exactRules: ~%.2f MB\n", float64(exactRulesMem)/1024/1024)
	
	totalEstimatedMem := rulesByMaskMem + quickLookupMem + exactRulesMem
	fmt.Printf("   估算总内存: ~%.2f MB\n", float64(totalEstimatedMem)/1024/1024)
	
	// 5. 查找效率分析
	fmt.Println("\n5. 查找效率分析:")
	fmt.Printf("   精确匹配覆盖率: %.2f%% (%d/%d)\n", 
		float64(totalExactRules)/float64(totalRules)*100, totalExactRules, totalRules)
	fmt.Printf("   快速查找覆盖率: %.2f%% (%d/%d)\n", 
		float64(totalQuickRules)/float64(totalRules)*100, totalQuickRules, totalRules)
	
	shortMaskRules := 0
	for i := 0; i < 16; i++ {
		shortMaskRules += len(m.rulesByMask[i])
	}
	fmt.Printf("   短掩码规则(<16位): %d (%.2f%%)\n", 
		shortMaskRules, float64(shortMaskRules)/float64(totalRules)*100)
}

// UpdateRule 更新规则（先删除再添加）
func (m *UltraFastIPMatcher) UpdateRule(oldRule, newRule string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	
	// 解析旧规则
	oldFastRule, err := m.parseRule(oldRule)
	if err != nil {
		return fmt.Errorf("解析旧规则失败: %v", err)
	}
	
	// 删除旧规则
	if err := m.deleteRuleInternal(oldFastRule); err != nil {
		return fmt.Errorf("删除旧规则失败: %v", err)
	}
	
	// 添加新规则
	newFastRule, err := m.parseRule(newRule)
	if err != nil {
		return fmt.Errorf("解析新规则失败: %v", err)
	}
	
	return m.addRuleInternal(newFastRule)
}

// DeleteRule 删除规则
func (m *UltraFastIPMatcher) DeleteRule(rule string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	
	fastRule, err := m.parseRule(rule)
	if err != nil {
		return err
	}
	
	return m.deleteRuleInternal(fastRule)
}

// deleteRuleInternal 内部删除规则方法（需要调用者持有锁）
func (m *UltraFastIPMatcher) deleteRuleInternal(fastRule *FastIPRule) error {
	// 从 rulesByMask 中删除
	maskRules := m.rulesByMask[fastRule.MaskLen]
	for i, rule := range maskRules {
		if rule.Network == fastRule.Network && rule.Mask == fastRule.Mask && 
		   rule.Port == fastRule.Port && rule.Rule == fastRule.Rule {
			// 删除元素
			m.rulesByMask[fastRule.MaskLen] = append(maskRules[:i], maskRules[i+1:]...)
			break
		}
	}
	
	// 从 quickLookup 中删除
	if fastRule.MaskLen >= 16 {
		prefix16 := fastRule.Network >> 16
		quickRules := m.quickLookup[prefix16]
		for i, rule := range quickRules {
			if rule.Network == fastRule.Network && rule.Mask == fastRule.Mask && 
			   rule.Port == fastRule.Port && rule.Rule == fastRule.Rule {
				m.quickLookup[prefix16] = append(quickRules[:i], quickRules[i+1:]...)
				break
			}
		}
	}
	
	// 从 exactRules 中删除
	if fastRule.MaskLen == 32 {
		exactRules := m.exactRules[fastRule.Network]
		for i, rule := range exactRules {
			if rule.Port == fastRule.Port && rule.Rule == fastRule.Rule {
				if len(exactRules) == 1 {
					delete(m.exactRules, fastRule.Network)
				} else {
					m.exactRules[fastRule.Network] = append(exactRules[:i], exactRules[i+1:]...)
				}
				break
			}
		}
	}
	
	return nil
}

// addRuleInternal 内部添加规则方法（需要调用者持有锁）
func (m *UltraFastIPMatcher) addRuleInternal(fastRule *FastIPRule) error {
	// 按掩码长度分组存储
	m.rulesByMask[fastRule.MaskLen] = append(m.rulesByMask[fastRule.MaskLen], *fastRule)
	
	// 构建快速查找表（前16位）
	if fastRule.MaskLen >= 16 {
		prefix16 := fastRule.Network >> 16
		m.quickLookup[prefix16] = append(m.quickLookup[prefix16], *fastRule)
	}
	
	// 精确匹配缓存
	if fastRule.MaskLen == 32 {
		m.exactRules[fastRule.Network] = append(m.exactRules[fastRule.Network], *fastRule)
	}
	
	return nil
}

// Clear 清空所有规则
func (m *UltraFastIPMatcher) Clear() {
	m.mu.Lock()
	defer m.mu.Unlock()
	
	// 清空所有数据结构
	for i := 0; i < 33; i++ {
		m.rulesByMask[i] = nil
	}
	
	for i := 0; i < 65536; i++ {
		m.quickLookup[i] = nil
	}
	
	m.exactRules = make(map[uint32][]FastIPRule)
}

// LoadFromTextFile 从文本文件加载规则
func (m *UltraFastIPMatcher) LoadFromTextFile(filename string) error {
	file, err := os.Open(filename)
	if err != nil {
		return fmt.Errorf("打开文件失败: %v", err)
	}
	defer file.Close()
	
	m.mu.Lock()
	defer m.mu.Unlock()
	
	scanner := bufio.NewScanner(file)
	lineNum := 0
	
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		
		// 跳过空行和注释
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		
		fastRule, err := m.parseRule(line)
		if err != nil {
			return fmt.Errorf("第%d行规则解析失败 [%s]: %v", lineNum, line, err)
		}
		
		if err := m.addRuleInternal(fastRule); err != nil {
			return fmt.Errorf("第%d行规则添加失败 [%s]: %v", lineNum, line, err)
		}
	}
	
	return scanner.Err()
}

// SaveToTextFile 保存规则到文本文件
func (m *UltraFastIPMatcher) SaveToTextFile(filename string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	file, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("创建文件失败: %v", err)
	}
	defer file.Close()
	
	writer := bufio.NewWriter(file)
	defer writer.Flush()
	
	// 写入文件头注释
	fmt.Fprintf(writer, "# Ultra Fast IP Matcher Rules\n")
	fmt.Fprintf(writer, "# Generated at: %s\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(writer, "# Total rules: %d\n\n", m.getTotalRulesCount())
	
	// 按掩码长度顺序写入规则
	for maskLen := 32; maskLen >= 0; maskLen-- {
		rules := m.rulesByMask[maskLen]
		if len(rules) > 0 {
			fmt.Fprintf(writer, "# Mask length: %d (%d rules)\n", maskLen, len(rules))
			for _, rule := range rules {
				fmt.Fprintf(writer, "%s\n", rule.Rule)
			}
			fmt.Fprintf(writer, "\n")
		}
	}
	
	return nil
}

// getTotalRulesCount 获取总规则数（内部方法，需要调用者持有锁）
func (m *UltraFastIPMatcher) getTotalRulesCount() int {
	total := 0
	for i := 0; i < 33; i++ {
		total += len(m.rulesByMask[i])
	}
	return total
}

// GetAllRules 获取所有规则
func (m *UltraFastIPMatcher) GetAllRules() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	var rules []string
	for i := 0; i < 33; i++ {
		for _, rule := range m.rulesByMask[i] {
			rules = append(rules, rule.Rule)
		}
	}
	
	return rules
}

// ipToUint32 将IPv4地址转换为uint32
func ipToUint32(ip net.IP) uint32 {
	if len(ip) < 4 {
		return 0
	}
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}