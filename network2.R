  library(shiny)
  library(dplyr)
  library(ggplot2)
  library(plotly)
  library(leaflet)
  library(isotree)
  library(DT)
  library(tidyr)
  library(scales)
  
  # Helper: safe numeric conversion
  to_num <- function(x) suppressWarnings(as.numeric(as.character(x)))
  
  # --- UI ---
  ui <- fluidPage(
    titlePanel("Interactive Real-Time Network Traffic Analytics"),
    
    absolutePanel(top = 10, right = 20, 
                  style="background-color:rgba(255,255,255,0.8);padding:5px 10px;border-radius:5px;",
                  textOutput("dataset_info")),
    
    sidebarLayout(
      sidebarPanel(
        numericInput("refresh_ms", "Refresh interval (ms):", value = 60000, min = 500, step = 500),
        numericInput("map_n", "Number of recent flows to show on map:", value = 20, min = 1),
        checkboxInput("do_classify", "Use saved model for classification", value = FALSE),
        actionButton("clear_data","Clear Accumulated Data"),
        br(),
        helpText("Live CSV file: live_packets.csv")
      ),
      
      mainPanel(
        tabsetPanel(
          tabPanel("Raw Data", DTOutput("raw_table")),
          tabPanel("Cleaning", DTOutput("clean_table")),
          tabPanel("Preprocessing", DTOutput("prep_table")),
          tabPanel("Analysis",
                   plotlyOutput("anomaly_timeseries"),
                   plotlyOutput("bar_anomaly_count"),
                   plotlyOutput("heatmap_plot")
          ),
          tabPanel("Visualization", 
                   plotlyOutput("pktlen_hist"),
                   leafletOutput("map", height = 500)
          ),
          tabPanel("Exploration",
                   DTOutput("explore_table"),
                   selectInput("filter_proto", "Protocol:", choices = c("ALL")),
                   selectInput("filter_anomaly", "Anomaly Type:", choices = c("ALL")),
                   textInput("filter_ip", "IP contains:"),
                   actionButton("apply_filter","Apply Filter")
          )
        )
      )
    )
  )
  
  # --- Server ---
  server <- function(input, output, session){
    
    rv <- reactiveValues(
      raw_data = tibble(),
      clean_data = tibble(),
      prep_data = tibble(),
      filtered_data = tibble()
    )
    
    # Clear accumulated data
    observeEvent(input$clear_data,{
      rv$raw_data <- tibble()
      rv$clean_data <- tibble()
      rv$prep_data <- tibble()
      rv$filtered_data <- tibble()
    })
    
    # Live CSV Reader
    live_data <- reactive({
      invalidateLater(input$refresh_ms, session)
      if(file.exists("live_packets.csv")){
        read.csv("live_packets.csv", stringsAsFactors=FALSE)
      } else data.frame()
    })
    
    # Dataset info
    output$dataset_info <- renderText({
      nrows <- nrow(rv$raw_data)
      fsize <- tryCatch(file.info("live_packets.csv")$size, error=function(e) NA)
      fsize_str <- if(!is.na(fsize)){
        if(fsize < 1024^2) paste0(round(fsize/1024,1), " KB")
        else if(fsize < 1024^3) paste0(round(fsize/(1024^2),1), " MB")
        else paste0(round(fsize/(1024^3),1), " GB")
      } else "N/A"
      paste0("Rows: ", nrows, " | File size: ", fsize_str)
    })
    
    # Accumulate raw data
    observe({
      df <- live_data()
      if(nrow(df)>0) rv$raw_data <- bind_rows(rv$raw_data, df) %>% distinct()
    })
    
    # Cleaning
    observe({
      df <- rv$raw_data
      if(nrow(df)==0) return()
      names(df) <- tolower(names(df))
      needed <- c("frame.time_epoch","ip.src","ip.dst","frame.len","ip.proto",
                  "tcp.srcport","tcp.dstport","udp.srcport","udp.dstport")
      for(n in needed) if(!n %in% names(df)) df[[n]] <- NA
      df <- df %>% filter(!is.na(ip.src) & !is.na(ip.dst)) %>% distinct()
      df$frame.time_epoch <- replace_na(to_num(df$frame.time_epoch), 0)
      df$frame.len <- replace_na(to_num(df$frame.len), 0)
      df$tcp.srcport <- replace_na(to_num(df$tcp.srcport), 0)
      df$tcp.dstport <- replace_na(to_num(df$tcp.dstport), 0)
      df$udp.srcport <- replace_na(to_num(df$udp.srcport), 0)
      df$udp.dstport <- replace_na(to_num(df$udp.dstport), 0)
      df$ip.proto <- as.character(df$ip.proto)
      rv$clean_data <- df
    })
    
    # Preprocessing / Flows
    observe({
      df <- rv$clean_data
      if(nrow(df)==0) return()
      fl <- df %>% mutate(
        srcport = ifelse(!is.na(tcp.srcport) & tcp.srcport!=0, tcp.srcport, udp.srcport),
        dstport = ifelse(!is.na(tcp.dstport) & tcp.dstport!=0, tcp.dstport, udp.dstport),
        proto = ifelse(is.na(ip.proto) | ip.proto=="", "UNK", ip.proto)
      ) %>%
        arrange(frame.time_epoch) %>%
        mutate(win = floor(frame.time_epoch/10)) %>%
        group_by(ip.src, ip.dst, srcport, dstport, proto, win) %>%
        summarise(
          packets=n(),
          bytes=sum(replace_na(frame.len,0)),
          pkt_len_mean=mean(replace_na(frame.len,0)),
          pkt_len_sd=sd(replace_na(frame.len,0)),
          start_time=min(frame.time_epoch),
          end_time=max(frame.time_epoch),
          .groups="drop"
        ) %>%
        mutate(duration=end_time-start_time,
               flow_id=paste0(ip.src,"_",ip.dst,"_",srcport,"_",dstport,"_",win)) %>%
        arrange(desc(start_time))
      rv$prep_data <- fl
    })
    
    # Analysis & Anomaly Detection
    analysis_res <- reactive({
      fl <- rv$prep_data
      if(nrow(fl)==0) return(tibble())
      
      num_feats <- c("packets","bytes","pkt_len_mean","pkt_len_sd","duration")
      X <- as.data.frame(lapply(fl[num_feats], function(x) replace_na(to_num(x),0)))
      
      iso <- tryCatch(isolation.forest(X, ntrees=100, nthreads=1), error=function(e) NULL)
      if(!is.null(iso)){
        fl$anomaly_score <- predict(iso,X)
        thr <- quantile(fl$anomaly_score,0.98, na.rm=TRUE)
        fl$anomaly_flag <- ifelse(fl$anomaly_score>=thr,"Anomaly","Normal")
      } else {
        fl$anomaly_score <- NA
        fl$anomaly_flag <- "Normal"
      }
      
      fl <- fl %>% mutate(
        anomaly_type=case_when(
          anomaly_flag=="Normal" ~ "Normal",
          packets>quantile(packets,0.95, na.rm=TRUE) ~ "High Packet Rate",
          bytes>quantile(bytes,0.95, na.rm=TRUE) ~ "High Throughput",
          duration<quantile(duration,0.05, na.rm=TRUE) & packets>50 ~ "Burst Attack",
          n_distinct(dstport)>10 & packets>50 ~ "Port Scan",
          TRUE ~ "New Threat"
        )
      )
      
      fl
    })
    
    # Dynamic filters
    observe({
      fl <- analysis_res()
      req(nrow(fl)>0)
      updateSelectInput(session, "filter_proto",
                        choices = c("ALL", sort(unique(fl$proto))))
      updateSelectInput(session, "filter_anomaly",
                        choices = c("ALL", sort(unique(fl$anomaly_type))))
    })
    
    # Exploration filters
    observeEvent(input$apply_filter, {
      fl <- analysis_res()
      if(nrow(fl)==0) return()
      if(input$filter_proto!="ALL") fl <- fl %>% filter(proto==input$filter_proto)
      if(input$filter_anomaly!="ALL") fl <- fl %>% filter(anomaly_type==input$filter_anomaly)
      if(nzchar(input$filter_ip)) fl <- fl %>% filter(grepl(input$filter_ip,ip.src)|grepl(input$filter_ip,ip.dst))
      rv$filtered_data <- fl
    })
    
    # Render tables
    output$raw_table <- renderDT({ req(rv$raw_data); datatable(rv$raw_data, options=list(scrollX=TRUE,pageLength=25)) })
    output$clean_table <- renderDT({ req(rv$clean_data); datatable(rv$clean_data, options=list(scrollX=TRUE,pageLength=25)) })
    output$prep_table <- renderDT({ req(rv$prep_data); datatable(rv$prep_data, options=list(scrollX=TRUE,pageLength=25)) })
    output$explore_table <- renderDT({
      fl <- rv$filtered_data
      if(nrow(fl)==0) fl <- analysis_res()
      req(fl)
      datatable(fl, options=list(scrollX=TRUE,pageLength=25))
    })
    
    # Plots
    output$anomaly_timeseries <- renderPlotly({
      fl <- analysis_res()
      req(nrow(fl)>0)
      fl <- fl %>% replace_na(list(anomaly_score=0))
      p <- ggplot(fl,aes(x=start_time,y=anomaly_score,color=anomaly_type,
                         text=paste("SRC:",ip.src,"DST:",ip.dst,"Packets:",packets,"Bytes:",bytes))) +
        geom_point() + geom_line() + labs(title="Anomaly Scores over Time")
      ggplotly(p,tooltip="text")
    })
    
    output$bar_anomaly_count <- renderPlotly({
      fl <- analysis_res()
      req(nrow(fl)>0)
      p <- ggplot(fl, aes(x=anomaly_type, fill=anomaly_type)) +
        geom_bar() +
        geom_text(stat='count', aes(label=after_stat(count)), vjust=-0.5) +
        labs(title="Anomaly Counts")
      ggplotly(p)
    })
    
    output$heatmap_plot <- renderPlotly({
      fl <- analysis_res()
      req(nrow(fl) > 0)
      
      # Replace NAs
      fl <- fl %>% replace_na(list(packets = 0, bytes = 0, anomaly_type = "Normal"))
      
      # Clip extreme values to 99th percentile for better visualization
      fl <- fl %>%
        mutate(
          packets_clipped = pmin(packets, quantile(packets, 0.99, na.rm=TRUE)),
          bytes_clipped   = pmin(bytes, quantile(bytes, 0.99, na.rm=TRUE))
        )
      
      # Heatmap: frequency of packet vs bytes
      heatmap <- plot_ly(
        fl,
        x = ~packets_clipped,
        y = ~bytes_clipped,
        type = 'histogram2d',
        colorscale = "Viridis",
        colorbar = list(title = "Frequency"),
        showscale = TRUE
      )
      
      # Scatter points: anomalies overlay
      scatter <- plot_ly(
        fl,
        x = ~packets_clipped,
        y = ~bytes_clipped,
        type = 'scatter',
        mode = 'markers',
        color = ~anomaly_type,
        colors = c("red","orange","purple","blue","yellow","green"),
        text = ~paste(
          "SRC:", ip.src,
          "<br>DST:", ip.dst,
          "<br>Packets:", packets,
          "<br>Bytes:", bytes,
          "<br>Anomaly:", anomaly_type
        ),
        marker = list(size = 8, opacity = 0.8)
      )
      
      # Overlay scatter on heatmap
      subplot(heatmap, scatter, nrows = 1, shareX = TRUE, shareY = TRUE) %>%
        layout(title = "Packet vs Bytes: Frequency Heatmap + Anomalies")
    })
    
    output$pktlen_hist <- renderPlotly({
      fl <- analysis_res()
      req(nrow(fl)>0)
      fl <- fl %>% mutate(pkt_len_mean = replace_na(pkt_len_mean, 0),
                          anomaly_type = replace_na(anomaly_type, "No Data"))
      
      p <- ggplot(fl, aes(x=pkt_len_mean, fill=anomaly_type,
                          text=paste("SRC:",ip.src,"DST:",ip.dst))) +
        geom_histogram(bins=40, alpha=0.7, position="identity") +
        labs(title="Packet Length Mean Histogram") +
        theme_minimal()
      
      ggplotly(p, tooltip="text")
    })
    
    # Leaflet map (Anomalies Only)
    output$map <- renderLeaflet({
      fl <- analysis_res()
      req(nrow(fl)>0)
      
      # Only anomalous flows
      anom_flows <- fl %>% filter(anomaly_flag=="Anomaly") %>%
        arrange(desc(anomaly_score)) %>% head(input$map_n)
      
      # If no anomalies, show empty map
      if(nrow(anom_flows)==0){
        return(leaflet() %>% addTiles() %>% setView(lng=100, lat=25, zoom=3))
      }
      
      # Random coordinates for visualization (replace with geolocation if available)
      anom_flows <- anom_flows %>% mutate(
        src_lat = runif(n(),5,55),
        src_lon = runif(n(),60,150),
        dst_lat = runif(n(),5,55),
        dst_lon = runif(n(),60,150),
        anomaly_type = replace_na(anomaly_type,"Unknown")
      )
      
      colors_map <- c(
        "High Packet Rate"="red",
        "High Throughput"="orange",
        "Burst Attack"="purple",
        "Port Scan"="blue",
        "New Threat"="yellow",
        "Unknown"="black"
      )
      
      m <- leaflet(anom_flows) %>% addTiles() %>% setView(lng=100, lat=25, zoom=3)
      
      # Draw only anomalous lines
      for(i in 1:nrow(anom_flows)){
        m <- addPolylines(
          m,
          lng=c(anom_flows$src_lon[i], anom_flows$dst_lon[i]),
          lat=c(anom_flows$src_lat[i], anom_flows$dst_lat[i]),
          color=colors_map[anom_flows$anomaly_type[i]],
          weight=3, opacity=0.9,
          label=paste0(
            "SRC: ", anom_flows$ip.src[i],
            " -> DST: ", anom_flows$ip.dst[i],
            "\nType: ", anom_flows$anomaly_type[i],
            "\nPackets: ", anom_flows$packets[i],
            "\nBytes: ", anom_flows$bytes[i]
          )
        )
      }
      
      # Add source/destination points
      m <- addCircleMarkers(m, lng=anom_flows$src_lon, lat=anom_flows$src_lat,
                            color="black", radius=4, label=anom_flows$ip.src)
      m <- addCircleMarkers(m, lng=anom_flows$dst_lon, lat=anom_flows$dst_lat,
                            color="gray", radius=4, label=anom_flows$ip.dst)
      
      m
    })
    
    
  }
  
  # Run App
  shinyApp(ui, server)
