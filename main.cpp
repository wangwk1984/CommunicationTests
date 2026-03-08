
//#include "functions/comm_back_received.h"

#include <iostream>
#include <string>
#include <vector>
#include <array>

#include <common/file_op.h>
#include <common/times.h>
#include <common/buffer.h>
#include <common/digits.h>
#include <communication/communication_handler.h>


#include <spdlog/spdlog.h>
#include <spdlog/sinks/basic_file_sink.h>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/fmt/bin_to_hex.h>
#include <spdlog/async.h>

#include <yaml-cpp/yaml.h>

#include <windows.h>            //  必须放其他windows头文件之前
#include <processthreadsapi.h>
#include <handleapi.h>






#ifdef _WIN32
#define PATH_SEG "\\"
#else
#define PATH_SEG "/"
#endif

inline std::string JoinPath(
    const std::string& path1
    , const std::string& path2
)
{
    return ( path1 + PATH_SEG + path2 );
}


static void RecordSPDFunc(
    const std::string& str
    , std::shared_ptr<spdlog::logger>& log_p
    , const bool if_out
)
{
    if( log_p != nullptr )
    {
        log_p->info( str );
        //log_p->flush();
    }
    if( if_out )
    {
        std::cout << str << std::endl;
    }
}





class SPDLogCleaner
{
public:
    SPDLogCleaner( const std::string& key )
        : _key( key )
    {}
    ~SPDLogCleaner()
    {
        spdlog::drop( _key );
    }


private:
    const std::string _key;

};




static std::atomic_bool sg_ifctrlc = false;
//          Ctrl+C控制信号
BOOL WINAPI CCHandlerRoutine(
    _In_ DWORD dwCtrlType
)
{
    switch( dwCtrlType )
    {
    case CTRL_C_EVENT:
        std::cerr << "\n!!!!   Ctrl-C!" << std::endl;
        sg_ifctrlc.store( true );
        break;
    default:
        break;
    }
    return TRUE;
}


inline bool IfDigit(
    const char& c
)
{
    return ( ( c >= '0' ) && ( c <= '9' ) );
}


//          IPv4字符串转数字串
static int TransIpv4StrToDigits(
    std::vector<int>& arr
    , const std::string& str
)
{
    static constexpr int s_ipv4_len = 4;

    int res = -1;
    arr.clear();
    int tmp_val = 0;
    bool if_exists = false;
    for( const auto& c : str )
    {
        if( IfDigit( c ) )
        {
            tmp_val = tmp_val * 10 + static_cast<int>( c - '0' );
            if_exists = true;
        }
        else if( if_exists )
        {
            arr.push_back( tmp_val );
            tmp_val = 0;
            if_exists = false;
        }
        if( arr.size() >= s_ipv4_len )
        {
            break;
        }
    }
    if( if_exists )
    {
        arr.push_back( tmp_val );
    }
    if( arr.size() == s_ipv4_len )
    {
        res = 0;
    }
    else
    {
        arr.clear();
    }

    return res;
}


//          加载通讯配置文件
int MapStrToCommT(
    CommonCommunication::CommType& comm_type
    , const std::string& type_str
)
{
    int res = -1;
    if( ( type_str.compare( "UDP" ) == 0 ) || ( type_str.compare( "udp" ) == 0 ) )
    {
        comm_type = CommonCommunication::CommType::IPv4UDP;
        res = 0;
    }
    else if( ( type_str.compare( "COM" ) == 0 ) || ( type_str.compare( "com" ) == 0 ) )
    {
        comm_type = CommonCommunication::CommType::COM;
        res = 0;
    }
    return res;
}       //  MapStrToCommT()

static int AnalyzeComCfg(
    CommonCommunication::PortConfig& cfg
    , YAML::Node& comm_node
)
{
    static const char loc_com_id_cstr[] = "com_id";
    static const char loc_com_baudrate_cstr[] = "com_baudrate";
    static const char loc_com_databits_cstr[] = "com_databits";
    static const char loc_com_stopbits_cstr[] = "com_stopbits";

    int res = -1;

    if(
        ( comm_node[loc_com_id_cstr] )
        && ( comm_node[loc_com_baudrate_cstr] )
        && ( comm_node[loc_com_databits_cstr] )
        && ( comm_node[loc_com_stopbits_cstr] )
        )
    {
        res = -2;
        int com_id = -1;
        int com_baudrate = -1;
        int com_databits = -1;
        int com_stopbits = -1;
        try
        {
            com_id = comm_node[loc_com_id_cstr].as<int>();
        }
        catch( const YAML::TypedBadConversion<int>& e )
        {
        }
        try
        {
            com_baudrate = comm_node[loc_com_baudrate_cstr].as<int>();
        }
        catch( const YAML::TypedBadConversion<int>& e )
        {
        }
        try
        {
            com_databits = comm_node[loc_com_databits_cstr].as<int>();
        }
        catch( const YAML::TypedBadConversion<int>& e )
        {
        }
        try
        {
            com_stopbits = comm_node[loc_com_stopbits_cstr].as<int>();
        }
        catch( const YAML::TypedBadConversion<int>& e )
        {
        }

        if(
            ( com_id > 0 )
            && ( com_baudrate > 0 )
            && ( com_databits > 0 )
            && ( com_stopbits > 0 )
            )
        {
            res = -3;
            std::string comstr( "COM0" );
            comstr[3] = ( '0' + com_id );
            cfg.comm_t = CommonCommunication::CommType::COM;
            cfg.id = com_id;
            cfg.port_strs.push_back( comstr );
            cfg.port_strs.push_back( "N" );
            cfg.port_values.push_back( com_baudrate );
            cfg.port_values.push_back( com_databits );
            cfg.port_values.push_back( com_stopbits );
            res = 0;
        }
    }       //  节点OK

    return res;
}       //  AnalyzeComCfg()

static int AnalyzeUDPCfg(
    CommonCommunication::PortConfig& cfg
    , YAML::Node& comm_node
)
{
    static const char loc_local_addr_cstr[] = "local_addr";
    static const char loc_local_port_cstr[] = "local_port";
    static const char loc_obj_addr_cstr[] = "obj_addr";
    static const char loc_obj_port_cstr[] = "obj_port";

    int res = -1;

    if(
        ( comm_node[loc_local_addr_cstr] )
        && ( comm_node[loc_local_port_cstr] )
        && ( comm_node[loc_obj_addr_cstr] )
        && ( comm_node[loc_obj_port_cstr] )
        )
    {
        res = -2;
        std::string local_addr_str, obj_addr_str;
        int local_port_val = -1;
        int obj_port_val = -1;
        //      提取
        try
        {
            local_addr_str = comm_node[loc_local_addr_cstr].as<std::string>();
        }
        catch( const YAML::TypedBadConversion<std::string>& e )
        {
        }
        try
        {
            obj_addr_str = comm_node[loc_obj_addr_cstr].as<std::string>();
        }
        catch( const YAML::TypedBadConversion<std::string>& e )
        {
        }
        try
        {
            local_port_val = comm_node[loc_local_port_cstr].as<int>();
        }
        catch( const YAML::TypedBadConversion<int>& e )
        {
        }
        try
        {
            obj_port_val = comm_node[loc_obj_port_cstr].as<int>();
        }
        catch( const YAML::TypedBadConversion<int>& e )
        {
        }
        //      解析
        if(
            ( !local_addr_str.empty() )
            && ( !obj_addr_str.empty() )
            && ( local_port_val > 0 )
            && ( obj_port_val > 0 )
            )
        {
            res = -3;
            std::vector<int> addr_loc_vals, addr_dst_vals;
            CommonUtility::ExtractIntegralsFromCstr( addr_loc_vals, local_addr_str.c_str() );
            CommonUtility::ExtractIntegralsFromCstr( addr_dst_vals, obj_addr_str.c_str() );
            if( ( addr_loc_vals.size() >= 4 ) && ( addr_dst_vals.size() >= 4 ) )
            {
                cfg.comm_t = CommonCommunication::CommType::IPv4UDP;
                cfg.id = 1230;
                cfg.port_strs.push_back( local_addr_str );
                cfg.port_strs.push_back( obj_addr_str );
                cfg.port_values.push_back( local_port_val );
                cfg.port_values.push_back( obj_port_val );

                res = 0;
            }
        }
    }

    return res;
}       //  AnalyzeUDPCfg()




//      加载通讯内容
static int LoadCommCfg(
    CommonCommunication::PortConfig& comm_cfg
    , const std::string& datasrc_filename
    , const std::string& main_dir
)
{
    static const char loc_cam_src_cstr[] = "cam_src";
    static const char loc_comm_cstr[] = "communication";
    static const char loc_comm_type_cstr[] = "type";

    int res = -1;
    comm_cfg.Reset();
    //      1.  检查输入
    if( CommonUtility::IfDirExists( main_dir ) )
    {
        res = 0;
    }
    //      2.  文件
    if( res == 0 )
    {
        res = -2;
        const std::string filepath( JoinPath( main_dir, datasrc_filename ) );
        if( CommonUtility::IfFileExists( filepath ) )
        {
            res = -22;
            //      解析节点
            YAML::Node filenode;
            try
            {
                filenode = YAML::LoadFile( filepath );
            }
            catch( const YAML::BadFile& e )
            {
            }
            //      文件
            if( filenode )
            {
                res = -23;
                YAML::Node comm_node;
                if( filenode[loc_comm_cstr] )
                {
                    comm_node = filenode[loc_comm_cstr];
                }
                if( comm_node )
                {
                    res = -24;
                    //      通讯类型
                    std::string type_str( "" );
                    try
                    {
                        type_str = comm_node[loc_comm_type_cstr].as<std::string>();
                    }
                    catch( const YAML::TypedBadConversion<std::string>& e )
                    {
                    }
                    CommonCommunication::CommType ct( CommonCommunication::CommType::COM );
                    const int ct_reti = MapStrToCommT( ct, type_str );
                    if( ct_reti == 0 )
                    {
                        res = -25;
                        //      根据类型解析不同参数
                        int commtype_flag = -1;
                        switch( ct )
                        {
                        case CommonCommunication::CommType::COM:
                            commtype_flag = AnalyzeComCfg(
                                comm_cfg
                                , comm_node
                            );
                            break;
                        case CommonCommunication::CommType::IPv4UDP:
                            commtype_flag = AnalyzeUDPCfg(
                                comm_cfg
                                , comm_node
                            );
                            break;
                        default:
                            break;
                        }
                        if( commtype_flag == 0 )
                        {
                            res = 0;
                        }
                    }       //  type OK.
                }       //  通讯节点
            }       //  文件节点
        }       //  file OK.
    }       //  res OK.
    return res;
}       //  LoadCommCfg()











struct MsgTemraryContainer
{
    std::chrono::steady_clock::time_point timestamp{ std::chrono::steady_clock::now() };
    uint32_t key = 0;
    std::vector<uint8_t> data;
};




static int RecvFunc( 
    const uint8_t* datap
    , const int length
    , const uint32_t portid
    , CommonUtility::NaiveBufQ<MsgTemraryContainer>& msg_q
    , std::shared_ptr<spdlog::logger>& logger
)
{
    const std::chrono::steady_clock::time_point cur_msg_tp{ std::chrono::steady_clock::now() };
    int res = -1;
    if( ( datap != nullptr ) && length > 0 )
    {
        MsgTemraryContainer msg;
        msg.key = portid;
        msg.timestamp = cur_msg_tp;
        msg.data.assign( length, 0 );
        memcpy( msg.data.data(), datap, length );
        msg_q.Push( std::move(msg) );

        if( logger != nullptr )
        {
            std::string strbuf;
            strbuf.reserve(256);
            strbuf += "L" + std::to_string( length )
                + ":  "
            ;
            
            for( int i = 0; i < length; ++i )
            {
                strbuf += " " + CommonUtility::S2Hex(static_cast<size_t>( datap[i] ), 2);
            }
            logger->info(
                strbuf
            );
        }

        res = 0;
    }
    return res;
}


struct Protocol1
{
    uint16_t val1=0;
    uint16_t val2 = 0;
    uint16_t sign = 0;
    uint16_t p1 = 0;
    uint16_t p2 = 0;
};

using ProtoHead1 = std::array<uint8_t, 3>;
inline bool HeadEq(
    const ProtoHead1& h1
    , const ProtoHead1& h2
)
{
    return ( 
        (h1[0]==h2[0])
        && ( h1[1] == h2[1] )
        && ( h1[2] == h2[2] )
        );
}

static const ProtoHead1 prot_head1{0x11,0x22,0x33};

static int RecvFunc1(
    const uint8_t* datap
    , const int length
    , const uint32_t portid
    , CommonUtility::NaiveBufQ<MsgTemraryContainer>& msg_q
    , std::shared_ptr<spdlog::logger>& logger
)
{
    const std::chrono::steady_clock::time_point cur_msg_tp{ std::chrono::steady_clock::now() };
    int res = -1;
    if( ( datap != nullptr ) && length > 0 )
    {
        MsgTemraryContainer msg;
        msg.key = portid;
        msg.timestamp = cur_msg_tp;
        msg.data.assign( length, 0 );
        memcpy( msg.data.data(), datap, length );
        msg_q.Push( std::move( msg ) );

        if( logger != nullptr )
        {
            int head_idx = 0;
            Protocol1 params;
            std::string strbuf;
            strbuf.reserve( 512 );
            strbuf += "L" + std::to_string( length );
            if( length >= 108 )
            {
                //  找位置
                head_idx = 60;
                if( !HeadEq( prot_head1, *(ProtoHead1*)( datap + head_idx ) ) )
                {
                    for( int i = 0; i < ( length - 3 ); ++i )
                    {
                        if( HeadEq( prot_head1, *(ProtoHead1*)( datap + i ) ) )
                        {
                            head_idx = i;
                            break;
                        }
                    }
                }
                memcpy( (uint8_t*)( &params ), datap + 85, sizeof( params ) );
            }

            //strbuf += ",  SP1 " + std::to_string( ((double)( params.val1 ))/8 - 500.0 ) + ", SP2 " + std::to_string( ((double)( params.val2 )) /8 - 500.0 );
            strbuf += ",  SP1 " + std::to_string( (int)( params.val1 ) ) + ", SP2 " + std::to_string( (int)( params.val2 ) );
            strbuf += ",  MC " + std::to_string( ( ( (size_t)( params.p2 ) ) << 16 ) + ( (size_t)( params.p1 ) ) ) + "  :";
            for( int i = head_idx; i < length; ++i )
            {
                strbuf += " " + CommonUtility::S2Hex( static_cast<size_t>( datap[i] ), 2 );
            }

            logger->info(
                strbuf
            );
        }

        res = 0;
    }
    return res;
}


static int TestPtotocol1()
{
    const uint8_t vals[108]{ 0x00, 0x12, 0x37, 0x6b, 0x01, 0x00, 0x50, 0x64, 0x00, 0x00, 0x1a, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x15, 0xb3, 0xff, 0x01, 0xa8, 0xc0, 0x73, 0x42, 0xc3, 0x28, 0x55, 0x00, 0x02, 0x00, 0xff, 0x00, 0x00, 0x00, 0x43, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xdd, 0xe3, 0x11, 0x22, 0x33, 0x01, 0xff, 0x10, 0x00, 0x00, 0x01, 0xa3, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x94, 0x2a, 0x5a, 0x23, 0xaa, 0x55, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };

    Protocol1 params;
    memcpy( (uint8_t*)( &params ), vals + 85, sizeof( params ) );

    std::cout << ";  SP1 " + std::to_string( (int)( params.val1 ) ) + ", SP2 " + std::to_string( (int)( params.val2 ) )
    << ";  MC " + std::to_string( ( ( (size_t)( params.p2 ) ) << 16 ) + ( (size_t)( params.p1 ) ) ) << std::endl;

    return 0;
}




/************************************
 *          
 */
static const std::string sg_str_logkey{"recv"};
static int LogCommRecv()
{
    static const std::string sloc_log_dirname{"Log"};
    static const std::string sloc_datasrc_filename{ "comm_src.yaml" };
    const std::chrono::system_clock::time_point timepoint = std::chrono::system_clock::now();
    const std::vector<int> datestamp( CommonUtility::TimeCount::DateAndTimeLOC() );
    const std::string datestamp_str( CommonUtility::TimeCount::StrOfDatestamp( datestamp ) );

    spdlog::init_thread_pool(8196,1);
    int res = -1;
    //      1.  目录等
    std::string exe_dir, log_dir, cfg_dir;
    {
        CommonUtility::GetExecutableDir( exe_dir );
        cfg_dir = exe_dir;
        log_dir = JoinPath( exe_dir, sloc_log_dirname );
        CommonUtility::CreateDirectoryEX( log_dir );
        res = 0;
    }

    //      2.  加载通讯参数
    CommonCommunication::PortConfig cfg;
    std::vector<int> local_ip, dst_ip;
    if( res == 0 )
    {
        res = -2;
        const int ana_reti = LoadCommCfg(
            cfg
            , sloc_datasrc_filename
            , cfg_dir
        );
        if( ana_reti == 0 )
        {
            res = -22;
            TransIpv4StrToDigits( local_ip, cfg.port_strs[0] );
            TransIpv4StrToDigits( dst_ip, cfg.port_strs[1] );
            if( ( local_ip.size() == 4 ) && ( dst_ip.size() == 4 ) )
            {
                res = 0;
            }
        }
        else
        {
            std::cerr << "<ERROR!> LoadComm. " << ana_reti << std::endl;
            res = -2000 + ana_reti;
        }
    }
    std::cout << "<LoadComm> " << res << ". Local [ " << cfg.port_strs[0] << ", " << cfg.port_values[0] << "], Dst [ " << cfg.port_strs[1] << ", " << cfg.port_values[1] << "]." << std::endl;

    //      3.  创建日志
    std::shared_ptr<spdlog::sinks::rotating_file_sink_mt> rot_sink_p;
    std::shared_ptr<spdlog::logger> recv_logger;
    std::unique_ptr<SPDLogCleaner> recv_cleaner;
    if( res==0 )
    {
        res = -3;
        const std::string recv_logpath( JoinPath( log_dir, "recv_" + datestamp_str + ".txt" ) );
        //recv_logger = spdlog::basic_logger_mt<spdlog::async_factory>( sg_str_logkey, recv_logpath );
        recv_logger = spdlog::rotating_logger_mt<spdlog::async_factory>( sg_str_logkey, recv_logpath, 10 * 1024 * 1024, 99999 );

        //rot_sink_p = std::make_shared<spdlog::sinks::rotating_file_sink_mt>( recv_logpath, 10*1024*1024, 9999999 );
        //recv_logger = std::make_shared<spdlog::async_logger>( sg_str_logkey, rot_sink_p, spdlog::thread_pool(), spdlog::async_overflow_policy::block );
        //spdlog::register_logger( recv_logger );

        recv_cleaner = std::make_unique<SPDLogCleaner>( sg_str_logkey );
        if( recv_logger != nullptr )
        {
            recv_logger->set_pattern( "[%Y-%m-%d %H:%M:%S.%e] %v" );
            res = 0;
        }
    }
    std::cout << "<CREATE_LOG> " << res << std::endl;

    //      4.  创建连接
    CommonUtility::NaiveBufQ<MsgTemraryContainer> msg_q;
    std::unique_ptr<CommonCommunication::CommHandler> comm_p;
    if( res == 0 )
    {
        res = -4;
        {
            cfg.id = cfg.id;
            cfg.comm_t = CommonCommunication::CommType::IPv4UDP;
            cfg.port_strs = { cfg.port_strs[0], cfg.port_strs[1] };
            cfg.port_values = { cfg.port_values[0], cfg.port_values[1] };
        }
        comm_p = CommonCommunication::CommHandler::Create(
            cfg
            , std::function<int( const uint8_t*, const int, const uint32_t )>(
                std::bind(
                    RecvFunc
                    , std::placeholders::_1
                    , std::placeholders::_2
                    , std::placeholders::_3
                    , std::ref( msg_q )
                    , std::ref( recv_logger )
                )
            )
        );
        if( ( comm_p != nullptr ) && ( comm_p->Enabled() ) )
        {
            res = 0;
        }
    }
    std::cout << "<LINK> " << res << std::endl;

    //      5.  开始接收和记录
    if( res == 0 )
    {
        res = -5;
        const std::chrono::system_clock::time_point base_tp_sys{std::chrono::system_clock::now()};
        const std::chrono::steady_clock::time_point base_tp_std{ std::chrono::steady_clock::now() };

        MsgTemraryContainer recv_msg;

        std::cout << "-------------------------------\nStart..." << std::endl;
        size_t mcount = 0;
        while( !sg_ifctrlc.load() )
        {
            const int got_reti = msg_q.WaitToGet(
                recv_msg
                , 100
            );
            if( got_reti == 0 )
            {
                ++mcount;
                std::cout << "\r>>" + std::to_string( mcount );
                if( ( ( mcount | 0xF ) == 0xF ) && ( recv_logger != nullptr ) )
                {
                    recv_logger->flush();
                }
            }
        }
        std::cout << std::endl;
        res = 0;
    }

    if( recv_logger != nullptr )
    {
        recv_logger->flush();
        recv_logger.reset();
    }
    spdlog::shutdown();
    return res;
}


static int LogCommRecvAndAnalyse1()
{
    static const std::string sloc_log_dirname{ "Log" };
    static const std::string sloc_log_basename{ "recv_1_" };
    static const std::string sloc_logana_basename{ "recv_analyze_1_" };
    static const std::string sloc_datasrc_filename{ "comm_src.yaml" };
    const std::chrono::system_clock::time_point timepoint = std::chrono::system_clock::now();
    const std::vector<int> datestamp( CommonUtility::TimeCount::DateAndTimeLOC() );
    const std::string datestamp_str( CommonUtility::TimeCount::StrOfDatestamp( datestamp ) );

    spdlog::init_thread_pool( 8196, 1 );
    int res = -1;
    //      1.  目录等
    std::string exe_dir, log_dir, cfg_dir;
    {
        CommonUtility::GetExecutableDir( exe_dir );
        cfg_dir = exe_dir;
        log_dir = JoinPath( exe_dir, sloc_log_dirname );
        CommonUtility::CreateDirectoryEX( log_dir );
        res = 0;
    }

    //      2.  加载通讯参数
    CommonCommunication::PortConfig cfg;
    std::vector<int> local_ip, dst_ip;
    if( res == 0 )
    {
        res = -2;
        const int ana_reti = LoadCommCfg(
            cfg
            , sloc_datasrc_filename
            , cfg_dir
        );
        if( ana_reti == 0 )
        {
            res = -22;
            TransIpv4StrToDigits( local_ip, cfg.port_strs[0] );
            TransIpv4StrToDigits( dst_ip, cfg.port_strs[1] );
            if( ( local_ip.size() == 4 ) && ( dst_ip.size() == 4 ) )
            {
                res = 0;
            }
        }
        else
        {
            std::cerr << "<ERROR!> LoadComm. " << ana_reti << std::endl;
            res = -2000 + ana_reti;
        }
    }
    std::cout << "<LoadComm> " << res << ". Local [ " << cfg.port_strs[0] << ", " << cfg.port_values[0] << "], Dst [ " << cfg.port_strs[1] << ", " << cfg.port_values[1] << "]." << std::endl;

    //      3.  创建日志
    //std::shared_ptr<spdlog::sinks::rotating_file_sink_mt> rot_sink_p;
    std::shared_ptr<spdlog::logger> recv_logger, ana_logger;
    std::unique_ptr<SPDLogCleaner> recv_cleaner, ana_cleaner;
    if( res == 0 )
    {
        res = -3;
        const std::string recv_logpath( JoinPath( log_dir, sloc_log_basename + datestamp_str + ".txt" ) );
        //recv_logger = spdlog::basic_logger_mt<spdlog::async_factory>( sg_str_logkey, recv_logpath );
        recv_logger = spdlog::rotating_logger_mt<spdlog::async_factory>( sg_str_logkey, recv_logpath, 10 * 1024 * 1024, 99999 );

        //rot_sink_p = std::make_shared<spdlog::sinks::rotating_file_sink_mt>( recv_logpath, 10*1024*1024, 9999999 );
        //recv_logger = std::make_shared<spdlog::async_logger>( sg_str_logkey, rot_sink_p, spdlog::thread_pool(), spdlog::async_overflow_policy::block );
        //spdlog::register_logger( recv_logger );

        recv_cleaner = std::make_unique<SPDLogCleaner>( sg_str_logkey );
        if( recv_logger != nullptr )
        {
            recv_logger->set_pattern( "[%Y-%m-%d %H:%M:%S.%e] %v" );
            res = 0;
        }
    }
    std::cout << "<CREATE_LOG> " << res << std::endl;

    //      4.  创建连接
    CommonUtility::NaiveBufQ<MsgTemraryContainer> msg_q;
    std::unique_ptr<CommonCommunication::CommHandler> comm_p;
    if( res == 0 )
    {
        res = -4;
        {
            cfg.id = cfg.id;
            cfg.comm_t = CommonCommunication::CommType::IPv4UDP;
            cfg.port_strs = { cfg.port_strs[0], cfg.port_strs[1] };
            cfg.port_values = { cfg.port_values[0], cfg.port_values[1] };
        }
        comm_p = CommonCommunication::CommHandler::Create(
            cfg
            , std::function<int( const uint8_t*, const int, const uint32_t )>(
                std::bind(
                    RecvFunc1
                    , std::placeholders::_1
                    , std::placeholders::_2
                    , std::placeholders::_3
                    , std::ref( msg_q )
                    , std::ref( recv_logger )
                )
            )
        );
        if( ( comm_p != nullptr ) && ( comm_p->Enabled() ) )
        {
            res = 0;
        }
    }
    std::cout << "<LINK> " << res << std::endl;

    //      5.  开始接收和记录
    if( res == 0 )
    {
        res = -5;
        const std::chrono::system_clock::time_point base_tp_sys{ std::chrono::system_clock::now() };
        const std::chrono::steady_clock::time_point base_tp_std{ std::chrono::steady_clock::now() };

        MsgTemraryContainer recv_msg;

        std::cout << "-------------------------------\nStart..." << std::endl;
        size_t mcount = 0;
        while( !sg_ifctrlc.load() )
        {
            const int got_reti = msg_q.WaitToGet(
                recv_msg
                , 100
            );
            if( got_reti == 0 )
            {
                ++mcount;
                std::cout << "\r>>" + std::to_string( mcount );
                if( ( ( mcount | 0xF ) == 0xF ) && ( recv_logger != nullptr ) )
                {
                    recv_logger->flush();
                }
            }
        }
        std::cout << std::endl;
        res = 0;
    }

    if( recv_logger != nullptr )
    {
        recv_logger->flush();
        recv_logger.reset();
    }
    spdlog::shutdown();
    return res;
}       //  LogCommRecvAndAnalyse1()




//  ==========================================================
int main( int argc, char** argv )
{
    const BOOL ctrl_ret = SetConsoleCtrlHandler( CCHandlerRoutine, TRUE );
    //std::cout << "<SetCtrl> " << ctrl_ret << std::endl;

    int res = -1;
    char mode{'1'};
    if( argc>1 )
    {
        //res = SimpleDemo::DoCommBackReceied(  );
        const std::string arg{ argv[1] };
        mode = arg[0];
    }

    if( mode == 'r' )
    {
        res = LogCommRecv();
    }
    else if( mode == '1' )
    {
        res = LogCommRecvAndAnalyse1();
    }

    //TestPtotocol1();
    std::cout << "-------  RETURN " << res << std::endl;
    std::cout << "==========  ALL DONE  ==========" << std::endl;
    return 0;
}
