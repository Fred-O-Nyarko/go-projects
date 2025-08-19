package main

import (
	"authentication/config"
	"authentication/helpers"
	"authentication/routes"
	"log"

	"github.com/gin-gonic/gin"
)

func main() {

	key := config.GenerateRandomKey()
	helpers.SetJWTKey(key)

	r := gin.Default()

	routes.SetupRoutes(r)

	// Start server

	r.Run(":8080")
	log.Print("Server started at port:", "8080")

}
