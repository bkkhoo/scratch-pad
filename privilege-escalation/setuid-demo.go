package main

import (
  "fmt"
  "os"
)

func main() {
  fmt.Println("Hello from the setuid demo!")
  fmt.Printf("Real UID: %d\n", os.Getuid())
  fmt.Printf("Effective UID: %d\n", os.Geteuid())
}
