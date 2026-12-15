from retrieval import test

def custome_code_prediction():
    '''
    code input formate: 

    "ImageLoader::ImageLoader(Element* element)
    : element_(element),
      image_complete_(true),
      loading_image_document_(false),
      suppress_error_events_(false) {
    RESOURCE_LOADING_DVLOG(1) << ""new ImageLoader "" << this;
    }"
    '''
    demo_code = """ImageLoader::ImageLoader(Element* element): element_(element),
          image_complete_(true),
          loading_image_document_(false),
          suppress_error_events_(false) {
        RESOURCE_LOADING_DVLOG(1) << ""new ImageLoader "" << this;
        }"""
    
    return test(demo_code,"c")

print(custome_code_prediction())
