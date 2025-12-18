package main

import (
	"fmt"
	"os"
	"time"
)

func main() {
	fmt.Println("=== Ultra Fast IP Matcher 完整功能测试 ===")
	
	// 1. 基本功能测试
	fmt.Println("\n1. 基本功能测试")
	matcher := NewUltraFastIPMatcher()
	
	// 添加测试规则
	testRules := []string{
		"192.168.1.0/24",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.1.100",
		"192.168.1.100:80",
		"8.8.8.8",
		"1.1.1.1",
		"127.0.0.1",
	}
	
	fmt.Printf("添加 %d 条规则...\n", len(testRules))
	for _, rule := range testRules {
		if err := matcher.AddRule(rule); err != nil {
			fmt.Printf("❌ 添加规则失败 [%s]: %v\n", rule, err)
		} else {
			fmt.Printf("✓ 添加规则: %s\n", rule)
		}
	}
	
	matcher.FinalizeBuild()
	
	// 显示统计
	stats := matcher.Stats()
	fmt.Printf("\n初始统计: 总规则 %d, 精确规则 %d, 快速查找条目 %d\n",
		stats["total_rules"], stats["exact_rules"], stats["quick_lookup_entries"])
	
	// 2. 更新规则测试
	fmt.Println("\n2. 更新规则测试")
	oldRule := "192.168.1.100"
	newRule := "192.168.1.101"
	
	fmt.Printf("更新规则: %s -> %s\n", oldRule, newRule)
	if err := matcher.UpdateRule(oldRule, newRule); err != nil {
		fmt.Printf("❌ 更新失败: %v\n", err)
	} else {
		fmt.Printf("✓ 更新成功\n")
	}
	
	// 验证更新
	matches, _ := matcher.Match("192.168.1.100")
	fmt.Printf("查询 192.168.1.100: %d 个匹配\n", len(matches))
	matches, _ = matcher.Match("192.168.1.101")
	fmt.Printf("查询 192.168.1.101: %d 个匹配\n", len(matches))
	
	// 3. 删除规则测试
	fmt.Println("\n3. 删除规则测试")
	deleteRule := "8.8.8.8"
	fmt.Printf("删除规则: %s\n", deleteRule)
	
	if err := matcher.DeleteRule(deleteRule); err != nil {
		fmt.Printf("❌ 删除失败: %v\n", err)
	} else {
		fmt.Printf("✓ 删除成功\n")
	}
	
	// 验证删除
	matches, _ = matcher.Match("8.8.8.8")
	fmt.Printf("查询 8.8.8.8: %d 个匹配\n", len(matches))
	
	// 更新统计
	stats = matcher.Stats()
	fmt.Printf("删除后统计: 总规则 %d\n", stats["total_rules"])
	
	// 4. 文本文件保存和加载测试
	fmt.Println("\n4. 文本文件保存和加载测试")
	
	textFile := "test_rules.txt"
	fmt.Printf("保存规则到文本文件: %s\n", textFile)
	
	start := time.Now()
	if err := matcher.SaveToTextFile(textFile); err != nil {
		fmt.Printf("❌ 保存失败: %v\n", err)
	} else {
		saveTime := time.Since(start)
		fmt.Printf("✓ 保存成功，耗时: %v\n", saveTime)
	}
	
	// 创建新的匹配器并从文本文件加载
	matcher2 := NewUltraFastIPMatcher()
	fmt.Printf("从文本文件加载规则: %s\n", textFile)
	
	start = time.Now()
	if err := matcher2.LoadFromTextFile(textFile); err != nil {
		fmt.Printf("❌ 加载失败: %v\n", err)
	} else {
		loadTime := time.Since(start)
		fmt.Printf("✓ 加载成功，耗时: %v\n", loadTime)
		
		matcher2.FinalizeBuild()
		stats2 := matcher2.Stats()
		fmt.Printf("加载后统计: 总规则 %d\n", stats2["total_rules"])
	}
	
	// 5. 文件信息查看
	fmt.Println("\n5. 文件信息查看")
	
	if textInfo, err := os.Stat(textFile); err == nil {
		fmt.Printf("文本文件大小: %d 字节\n", textInfo.Size())
	}
	
	// 6. 大规模数据测试（如果存在ips_fast.txt）
	fmt.Println("\n6. 大规模数据加载速度测试")
	
	if _, err := os.Stat("ips_fast.txt"); err == nil {
		fmt.Println("发现 ips_fast.txt，进行大规模测试...")
		
		// 测试文本文件加载
		matcher4 := NewUltraFastIPMatcher()
		fmt.Println("测试大规模文本文件加载...")
		
		start = time.Now()
		if err := matcher4.LoadFromTextFile("ips_fast.txt"); err != nil {
			fmt.Printf("❌ 大规模文本加载失败: %v\n", err)
		} else {
			textLoadTime := time.Since(start)
			matcher4.FinalizeBuild()
			
			stats4 := matcher4.Stats()
			fmt.Printf("✓ 文本加载成功: %d 规则，耗时: %v\n", 
				stats4["total_rules"], textLoadTime)
			
			// 测试重新加载相同文件的性能
			fmt.Println("测试重新加载相同文件...")
			matcher5 := NewUltraFastIPMatcher()
			
			start = time.Now()
			if err := matcher5.LoadFromTextFile("ips_fast.txt"); err != nil {
				fmt.Printf("❌ 重新加载失败: %v\n", err)
			} else {
				reloadTime := time.Since(start)
				matcher5.FinalizeBuild()
				stats5 := matcher5.Stats()
				fmt.Printf("✓ 重新加载成功: %d 规则，耗时: %v\n", 
					stats5["total_rules"], reloadTime)
				
				// 性能对比
				fmt.Printf("\n=== 大规模数据加载性能统计 ===\n")
				fmt.Printf("首次加载: %v\n", textLoadTime)
				fmt.Printf("重新加载: %v\n", reloadTime)
				
				avgTime := (textLoadTime + reloadTime) / 2
				fmt.Printf("平均加载时间: %v\n", avgTime)
				
				rulesPerSecond := float64(stats4["total_rules"]) / avgTime.Seconds()
				fmt.Printf("加载速度: %.0f 规则/秒\n", rulesPerSecond)
			}
		}
	} else {
		fmt.Println("未找到 ips_fast.txt，跳过大规模测试")
		fmt.Println("提示: 运行 'go run generate_ips_fast.go' 生成测试数据")
	}
	
	// 7. 功能验证测试
	fmt.Println("\n7. 功能验证测试")
	
	testIPs := []string{
		"192.168.1.50",    // 应该匹配 192.168.1.0/24
		"192.168.1.101",   // 应该匹配更新后的精确规则
		"10.1.2.3",        // 应该匹配 10.0.0.0/8
		"8.8.8.8",         // 应该无匹配（已删除）
		"1.1.1.1",         // 应该匹配精确规则
	}
	
	for _, testIP := range testIPs {
		matches, err := matcher.Match(testIP)
		if err != nil {
			fmt.Printf("❌ 查询 %s 失败: %v\n", testIP, err)
		} else {
			fmt.Printf("🔍 查询 %s: %d 个匹配", testIP, len(matches))
			if len(matches) > 0 {
				fmt.Printf(" -> %s", matches[0].Rule)
			}
			fmt.Println()
		}
	}
	
	// 清理测试文件
	fmt.Println("\n8. 清理测试文件")
	os.Remove(textFile)
	fmt.Println("✓ 清理完成")
	
	fmt.Println("\n✅ Ultra Fast IP Matcher 完整功能测试完成！")
}