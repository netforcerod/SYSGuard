# SYSGuard v2.1
# Validatore strutturale report Lynis
# Versione di sviluppo - validazione rafforzata

function invalid(message) {
    print "[ERROR] " message
    failed=1
}

function count_tests(value,key,    a,n,i,total) {
    if (value == "")
        return 0

    n=split(value,a,"[|]")
    total=0

    for (i=1; i<=n; i++) {
        if (a[i] == "") {
            if (i != n)
                invalid("Elemento vuoto in " key)
            continue
        }

        if (a[i] !~ /^[A-Z][A-Z0-9]*-[0-9]+$/)
            invalid("Identificativo non valido in " key ": " a[i])

        total++
    }

    return total
}

function valid_datetime(value,    year,month,day,hour,minute,second,maxday) {
    if (value !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/)
        return 0

    year=substr(value,1,4)+0
    month=substr(value,6,2)+0
    day=substr(value,9,2)+0
    hour=substr(value,12,2)+0
    minute=substr(value,15,2)+0
    second=substr(value,18,2)+0

    if (year < 1 || month < 1 || month > 12)
        return 0

    if (hour > 23 || minute > 59 || second > 59)
        return 0

    if (month == 2) {
        maxday=28

        if (year % 400 == 0 ||
            (year % 4 == 0 && year % 100 != 0))
            maxday=29

    } else if (month == 4 || month == 6 ||
               month == 9 || month == 11) {
        maxday=30
    } else {
        maxday=31
    }

    if (day < 1 || day > maxday)
        return 0

    return 1
}

BEGIN {
    nfields=split("report_datetime_start report_datetime_end lynis_version hardening_index tests_executed tests_skipped finish", fields, " ")
}

/^[[:space:]]*[^#[:space:]]/ {
    last=$0
}

/^warning\[\]=/ {
    warnings++

    if ($0 ~ /^warning\[\]=[[:space:]]*$/)
        invalid("Warning vuoto.")
}

/^suggestion\[\]=/ {
    suggestions++

    if ($0 ~ /^suggestion\[\]=[[:space:]]*$/)
        invalid("Suggerimento vuoto.")
}

/^(report_datetime_start|report_datetime_end|lynis_version|hardening_index|tests_executed|tests_skipped|finish)=/ {
    key=$0
    sub(/=.*/, "", key)

    value=$0
    sub(/^[^=]*=/, "", value)

    count[key]++
    data[key]=value
}

END {
    for (i=1; i<=nfields; i++) {
        key=fields[i]

        if (count[key] != 1)
            invalid("Campo assente o duplicato: " key)
    }

    start=data["report_datetime_start"]
    end=data["report_datetime_end"]

    start_valid=valid_datetime(start)
    end_valid=valid_datetime(end)

    if (!start_valid)
        invalid("Data iniziale non valida.")

    if (!end_valid)
        invalid("Data finale non valida.")

    if (start_valid && end_valid && end < start)
        invalid("Data finale precedente alla data iniziale.")

    if (data["lynis_version"] ~ /^[[:space:]]*$/)
        invalid("Versione Lynis assente.")

    hardening=data["hardening_index"]

    if (hardening !~ /^[0-9]+$/ ||
        hardening+0 > 100)
        invalid("Hardening index non valido.")

    if (data["finish"] != "true" ||
        last != "finish=true")
        invalid("Report non completato.")

    executed=count_tests(data["tests_executed"],"tests_executed")
    skipped=count_tests(data["tests_skipped"],"tests_skipped")

    if (executed == 0)
        invalid("Nessun test eseguito.")

    if (failed)
        exit 10

    print "[OK] Struttura report valida."
    printf "Versione Lynis: %s\n", data["lynis_version"]
    printf "Hardening index: %d/100\n", hardening
    printf "Test eseguiti: %d\n", executed
    printf "Test saltati: %d\n", skipped
    printf "Warning: %d\n", warnings
    printf "Suggerimenti: %d\n", suggestions
}