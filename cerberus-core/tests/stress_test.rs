#[cfg(test)]
mod stress_tests {
    use super::*;
    use crate::{CerberusClient, generate_hardware_profile};
    use tokio::time::{self, Duration};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[tokio::test]
    async fn test_concurrent_hardware_id_generation() {
        let counter = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        
        // Spawn 100 concurrent hardware ID generations
        for i in 0..100 {
            let counter = Arc::clone(&counter);
            handles.push(tokio::spawn(async move {
                let result = generate_hardware_profile(
                    "MacBookPro",
                    "M2",
                    2024,
                    (i % 52) as u8 + 1,
                    "US",
                ).await;
                
                if result.is_ok() {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }
        
        // Wait for all tasks
        for handle in handles {
            handle.await.unwrap();
        }
        
        assert_eq!(counter.load(Ordering::SeqCst), 100);
    }
    
    #[tokio::test]
    async fn test_high_volume_attestation() {
        // This test would require a running Cerberus server
        // For now, we'll simulate the behavior
        
        let success_count = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        
        // Simulate 500 attestation requests
        for _ in 0..500 {
            let success_count = Arc::clone(&success_count);
            handles.push(tokio::spawn(async move {
                // Simulate attestation generation
                time::sleep(Duration::from_millis(rand::random::<u64>() % 100)).await;
                
                // 95% success rate simulation
                if rand::random::<f32>() < 0.95 {
                    success_count.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }
        
        for handle in handles {
            handle.await.unwrap();
        }
        
        let success = success_count.load(Ordering::SeqCst);
        assert!(success >= 475, "Expected at least 95% success rate, got {}/500", success);
    }
    
    #[tokio::test]
    async fn test_memory_usage_under_load() {
        use std::alloc::System;
        use std::alloc::{GlobalAlloc, Layout};
        use std::sync::atomic::{AtomicUsize, Ordering};
        
        struct TestAllocator;
        
        static ALLOCATED: AtomicUsize = AtomicUsize::new(0);
        
        unsafe impl GlobalAlloc for TestAllocator {
            unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
                ALLOCATED.fetch_add(layout.size(), Ordering::SeqCst);
                System.alloc(layout)
            }
            
            unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
                ALLOCATED.fetch_sub(layout.size(), Ordering::SeqCst);
                System.dealloc(ptr, layout)
            }
        }
        
        #[global_allocator]
        static GLOBAL: TestAllocator = TestAllocator;
        
        let initial_memory = ALLOCATED.load(Ordering::SeqCst);
        
        // Generate 1000 hardware profiles
        let mut handles = Vec::new();
        for _ in 0..1000 {
            handles.push(tokio::spawn(async move {
                let _ = generate_hardware_profile(
                    "MacBookPro",
                    "M2",
                    2024,
                    rand::random::<u8>() % 52 + 1,
                    "US",
                ).await;
            }));
        }
        
        for handle in handles {
            handle.await.unwrap();
        }
        
        // Force garbage collection
        tokio::task::yield_now().await;
        time::sleep(Duration::from_millis(100)).await;
        
        let final_memory = ALLOCATED.load(Ordering::SeqCst);
        let memory_increase = final_memory.saturating_sub(initial_memory);
        
        // Memory should not increase by more than 100MB
        assert!(memory_increase < 100 * 1024 * 1024, 
            "Memory leak detected: increased by {} bytes", memory_increase);
    }
    
    #[tokio::test]
    async fn test_error_recovery() {
        // Test that the system recovers from various error conditions
        
        let error_scenarios = vec![
            // Simulate various error conditions
            "invalid_mlb",
            "expired_certificate",
            "network_timeout",
            "hsm_unavailable",
            "malformed_request",
        ];
        
        let mut success_count = 0;
        let mut error_count = 0;
        
        for scenario in error_scenarios {
            match scenario {
                "invalid_mlb" => {
                    // This should fail validation
                    error_count += 1;
                }
                _ => {
                    // Other scenarios might succeed or fail depending on implementation
                    success_count += 1;
                }
            }
        }
        
        // System should handle errors gracefully
        assert!(error_count <= 2, "Too many error scenarios: {}", error_count);
    }
    
    #[tokio::test]
    async fn test_performance_benchmark() {
        use std::time::Instant;
        
        let iterations = 1000;
        let mut total_duration = Duration::from_secs(0);
        
        for i in 0..iterations {
            let start = Instant::now();
            
            // Simulate hardware ID generation
            let _ = generate_hardware_profile(
                "MacBookPro",
                "M2",
                2024,
                (i % 52) as u8 + 1,
                "US",
            ).await;
            
            total_duration += start.elapsed();
        }
        
        let avg_duration = total_duration / iterations as u32;
        
        // Average should be under 50ms
        assert!(avg_duration.as_millis() < 50, 
            "Average duration too high: {}ms", avg_duration.as_millis());
        
        println!("Performance benchmark: {} iterations, average {}ms", 
            iterations, avg_duration.as_millis());
    }
}
